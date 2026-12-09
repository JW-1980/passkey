#!/usr/bin/env bash
#
# Runs every check of this repository that the machine has the tools for, and says at the end which
# ones passed, failed or did not run. Exit code 1 when a check failed.
#
#   tools/verify.sh
#
# Android needs ANDROID_HOME (or packages/android/local.properties). The Tauri plugin needs the
# webkit2gtk-4.1 development files on Linux. PHPStan needs
# vendor/bin/phpstan, or PHPSTAN=/path/to/phpstan.phar.

set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

passed=() ; failed=() ; skipped=()

run() { # name, directory, command...
    local name="$1" dir="$2"; shift 2
    echo "── ${name}"
    if (cd "${ROOT}/${dir}" && "$@"); then passed+=("${name}"); else failed+=("${name}"); fi
}
skip() { skipped+=("$1 — $2"); }

# PHP
if [[ -x packages/php/vendor/bin/phpunit ]]; then
    run "php: tests" packages/php vendor/bin/phpunit
    run "php: style" packages/php vendor/bin/pint --test
    if [[ -n "${PHPSTAN:-}" ]]; then
        run "php: static analysis" packages/php php "${PHPSTAN}" analyse --no-progress --memory-limit=1G
    elif [[ -x packages/php/vendor/bin/phpstan ]]; then
        run "php: static analysis" packages/php vendor/bin/phpstan analyse --no-progress --memory-limit=1G
    else
        skip "php: static analysis" "phpstan is not installed"
    fi
else
    skip "php" "run 'composer install' at the repository root"
fi

# JavaScript
if [[ -d packages/js/node_modules ]]; then
    run "js: types" packages/js npm run -s typecheck
    run "js: tests" packages/js npm test --silent
    # dist is committed (the package is installed from git without a build step); it must equal a
    # fresh build, and the package must have no install-time script. Before "js: build", which
    # rewrites dist.
    run "js: committed dist is current" packages/js npm run -s check:dist
    run "js: build" packages/js npm run -s build
    run "js: example bundle" packages/js npm run -s build:example
    run "js: firebase example bundle" packages/js npm run -s build:firebase-example
    # The webview script of the Tauri example (examples/tauri/ui/app.js, not committed).
    run "js: tauri example bundle" packages/js npm run -s build:tauri-example
    # The drop-in script of the Laravel package is committed; it must equal a fresh build.
    run "js: drop-in script is current" packages/js npm run -s check:dropin
else
    skip "js" "run 'npm install' in packages/js"
fi

# Rust
if command -v cargo >/dev/null; then
    run "rust: format" packages/desktop cargo fmt --check
    run "rust: lints" packages/desktop cargo clippy --all-targets -- -D warnings
    run "rust: tests" packages/desktop cargo test
    run "rust: example" packages/desktop cargo build --example handoff
    run "rust firebase: format" packages/firebase cargo fmt --check
    run "rust firebase: lints" packages/firebase cargo clippy --all-features --all-targets -- -D warnings
    run "rust firebase: tests" packages/firebase cargo test --all-features
    # The crate must build for an app that verifies no ID tokens itself (no `verify` feature).
    run "rust firebase: without verify" packages/firebase cargo clippy --no-default-features --features desktop --all-targets -- -D warnings
    run "rust firebase: example" packages/firebase cargo build --features desktop --example desktop_sign_in
    run "rust client: format" packages/client cargo fmt --check
    run "rust client: lints" packages/client cargo clippy --all-targets --features reqwest,handoff-code -- -D warnings
    run "rust client: tests" packages/client cargo test --features reqwest,handoff-code
    if rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
        run "rust client: lints (wasm)" packages/client cargo clippy --target wasm32-unknown-unknown --features web,handoff-code -- -D warnings
        run "wasm example: format" examples/wasm cargo fmt --check
        run "wasm example: lints" examples/wasm cargo clippy --target wasm32-unknown-unknown -- -D warnings
        # build.sh itself refuses a wasm-bindgen command of another version than Cargo.lock's crate.
        if command -v wasm-bindgen >/dev/null; then
            run "wasm example: build" examples/wasm ./build.sh
        else
            skip "wasm example: build" "wasm-bindgen is not installed (examples/wasm/build.sh prints the command)"
        fi
    else
        skip "rust client: wasm" "run 'rustup target add wasm32-unknown-unknown'"
    fi
    # The Tauri plugin links against the system webview on Linux, so it needs its development files.
    if [[ "$(uname -s)" != Linux ]] || pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
        run "tauri plugin: format" packages/tauri cargo fmt --check
        run "tauri plugin: lints" packages/tauri cargo clippy --all-targets -- -D warnings
        run "tauri plugin: tests" packages/tauri cargo test
        run "tauri example: format" examples/tauri/src-tauri cargo fmt --check
        run "tauri example: lints" examples/tauri/src-tauri cargo clippy --all-targets -- -D warnings
        run "tauri example: tests" examples/tauri/src-tauri cargo test
    else
        skip "tauri plugin" "needs the webkit2gtk-4.1 development files (libwebkit2gtk-4.1-dev)"
    fi
    if rustup target list --installed 2>/dev/null | grep -qx aarch64-linux-android \
        && [[ -n "${CC_aarch64_linux_android:-}" ]]; then
        run "tauri plugin: check (android)" packages/tauri cargo check --target aarch64-linux-android
    else
        skip "tauri plugin: check (android)" "needs the aarch64-linux-android target and CC_aarch64_linux_android (NDK clang)"
    fi
else
    skip "rust" "cargo is not installed"
fi

# Android
if [[ -n "${ANDROID_HOME:-}" || -f packages/android/local.properties ]] && command -v gradle >/dev/null; then
    run "android: tests and build" packages/android gradle --no-daemon -q testDebugUnitTest assembleRelease
else
    skip "android" "needs gradle and an Android SDK (ANDROID_HOME)"
fi
# The plugin's Kotlin part compiles against Tauri's Android API, which the plugin's build script
# copies to android/.tauri when the crate is built or checked for an Android target.
if [[ -n "${ANDROID_HOME:-}" || -f packages/tauri/android/local.properties ]] && command -v gradle >/dev/null \
    && [[ -d packages/tauri/android/.tauri/tauri-api ]]; then
    run "tauri plugin android: tests and build" packages/tauri/android gradle --no-daemon -q testDebugUnitTest assembleRelease
else
    skip "tauri plugin android" "needs gradle, an Android SDK and 'cargo check --target aarch64-linux-android' in packages/tauri"
fi

# End to end
if [[ -f examples/plain-php/public/app.js && -x packages/php/vendor/bin/phpunit ]] \
    && node -e "require('playwright')" 2>/dev/null; then
    run "end to end" . node --test e2e/passkey.e2e.mjs
else
    skip "end to end" "needs the example bundle, the PHP dependencies and Playwright"
fi
if [[ -f packages/php/resources/dist/passkey.js && -f packages/php/vendor/bin/testbench ]] \
    && node -e "require('playwright')" 2>/dev/null; then
    run "end to end: laravel drop-in" . node --test e2e/dropin.e2e.mjs
else
    skip "end to end: laravel drop-in" "needs the PHP dependencies (with Testbench) and Playwright"
fi
if [[ -f examples/wasm/pkg/passkey_wasm_example_bg.wasm && -f packages/php/vendor/autoload.php ]] \
    && node -e "require('playwright')" 2>/dev/null; then
    run "end to end: wasm" . node --test e2e/wasm.e2e.mjs
else
    skip "end to end: wasm" "needs the built module (examples/wasm/build.sh), the PHP dependencies and Playwright"
fi
# The Firebase tests (PHP EmulatorTest, Rust tests/emulator.rs, e2e/firebase.e2e.mjs) run against
# the Firebase Auth emulator when FIREBASE_AUTH_EMULATOR_HOST is set; without it they skip.
if [[ -n "${FIREBASE_AUTH_EMULATOR_HOST:-}" && -f examples/firebase-hub/public/app.js ]] \
    && node -e "require('playwright')" 2>/dev/null; then
    run "end to end: firebase" . node --test e2e/firebase.e2e.mjs
else
    skip "end to end: firebase" "needs FIREBASE_AUTH_EMULATOR_HOST (firebase emulators:start --only auth --project demo-passkey-test)"
fi

echo
echo "Passed (${#passed[@]}):"; printf '  %s\n' "${passed[@]:-none}"
echo "Did not run (${#skipped[@]}):"; printf '  %s\n' "${skipped[@]:-none}"
echo "Failed (${#failed[@]}):"; printf '  %s\n' "${failed[@]:-none}"
[[ ${#failed[@]} -eq 0 ]]

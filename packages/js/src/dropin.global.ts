import { browserAuthenticator } from './browser.js';
import { createDropIn, installGlobal } from './dropin.js';
import type { DropInScript, PasskeyDropIn } from './dropin.js';

/**
 * Bundle entry of the drop-in script (`npm run build:dropin` →
 * `packages/php/resources/dist/passkey.js`). Load it with a classic script tag:
 *
 *   <script src="/passkey/client.js" defer></script>
 *
 * It defines `window.Passkey`, once: the property cannot be reassigned, and loading the script a
 * second time changes nothing. It must not be loaded as a module: a module has no
 * `document.currentScript`, so the script could not tell where it came from.
 */

declare global {
  interface Window {
    Passkey: PasskeyDropIn;
  }
}

/**
 * Reads a property of `document` through the getter of `Document.prototype`. An element with
 * `name="currentScript"` or `name="cookie"` in the page (injected markup that is not script)
 * replaces `document.currentScript` and `document.cookie`, and would otherwise decide where the
 * passkey requests go; the prototype's getter cannot be replaced that way.
 */
function documentProperty(name: 'currentScript' | 'cookie'): unknown {
  const getter = Object.getOwnPropertyDescriptor(Document.prototype, name)?.get;
  return getter === undefined ? undefined : getter.call(document);
}

function currentScript(): DropInScript | null {
  const element = documentProperty('currentScript');
  if (!(element instanceof HTMLScriptElement) || element.src === '') {
    return null;
  }
  return { src: element.src, baseUrl: element.getAttribute('data-base-url') };
}

// `document.currentScript` only exists while the script is being evaluated: read it now.
const script = currentScript();

// Once per page. A second run of this file (another tag, whoever added it) is a no-op: it cannot
// replace `window.Passkey` or move its base URL.
installGlobal(window, 'Passkey', () =>
  createDropIn({
    script,
    pageUrl: () => window.location.href,
    cookies: () => {
      const cookies = documentProperty('cookie');
      return typeof cookies === 'string' ? cookies : '';
    },
    authenticator: browserAuthenticator(),
  }),
);

import type { PasskeyDropIn } from './dropin.js';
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

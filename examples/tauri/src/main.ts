import { isPasskeyError } from '../../../packages/js/src/index.js';
import { tauriPasskeys } from '../../../packages/js/src/tauri.js';

const passkeys = tauriPasskeys();
const button = (id: string) => document.getElementById(id) as HTMLButtonElement;
const status = document.getElementById('status') as HTMLParagraphElement;

async function signIn(run: () => Promise<unknown>): Promise<void> {
  status.textContent = 'Waiting…';
  button('cancel').hidden = false;
  try {
    // The session answer is the application's own: here it is only shown.
    status.textContent = `Signed in: ${JSON.stringify(await run())}`;
  } catch (error) {
    // An application shows its own text per code; `cancelled` is not an error to report.
    status.textContent = isPasskeyError(error) ? `Not signed in (${error.code}${error.serverCode ? `, ${error.serverCode}` : ''}).` : String(error);
  } finally {
    button('cancel').hidden = true;
  }
}

const support = await passkeys.support();
button('browser').hidden = !support.browser;
button('native').hidden = !support.native;
// The code is shown while the person is in the browser; the page there shows the same one.
const showCode = (code: string) => {
  status.textContent = `Waiting for the browser. Allow there only when it shows the code ${code}.`;
};
button('browser').addEventListener('click', () => void signIn(() => passkeys.signInWithBrowser({ onCode: showCode })));
button('native').addEventListener('click', () => void signIn(() => passkeys.signIn()));
button('cancel').addEventListener('click', () => void passkeys.cancelBrowserSignIn());

// The page of the WASM example. Everything about passkeys happens in Rust (../src/lib.rs); this
// file loads the module and connects the buttons. Account creation and sign-out are the example
// application's own routes, not part of the passkey client.
import init, { Passkeys } from './pkg/passkey_wasm_example.js';

const $ = (id) => document.getElementById(id);
const csrf = document.querySelector('meta[name="csrf-token"]')?.content ?? '';

/** Shows a result; `code` is the passkey error code, if the action failed. */
function status(text, error) {
  const element = $('status');
  element.dataset.code = error?.code ?? '';
  element.dataset.serverCode = error?.serverCode ?? '';
  element.dataset.httpStatus = error?.status ?? '';
  element.textContent = text;
}

function explain(error) {
  switch (error?.code) {
    case 'cancelled':
      return 'The passkey prompt was closed.';
    case 'unsupported':
      return 'This browser does not support passkeys.';
    case 'already_registered':
      return 'This device already has a passkey for this account.';
    case 'server':
      if (error.serverCode === 'second_factor_required') {
        return 'This account already has a second factor: sign in with it (or with a passkey) before adding a passkey.';
      }
      if (error.serverCode === 'reauthentication_required') {
        return 'Sign in again before adding a passkey.';
      }
      return typeof error?.message === 'string' ? error.message : 'Something went wrong.';
    default:
      return typeof error?.message === 'string' ? error.message : 'Something went wrong.';
  }
}

async function api(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return response.json();
}

await init();
const passkeys = new Passkeys('/passkey', csrf);
$('support').textContent = (await passkeys.isSupported()) ? 'yes' : 'no';

async function render() {
  const { account } = await api('GET', '/api/me');
  $('guest').hidden = account != null;
  $('member').hidden = account == null;
  const list = $('list');
  list.replaceChildren();
  if (account == null) {
    return;
  }
  $('who').textContent = account.name;
  for (const passkey of await passkeys.list()) {
    const item = document.createElement('li');
    item.dataset.id = passkey.id;
    item.textContent = `${passkey.name} — ${passkey.lastUsedAt === null ? 'never used' : `last used ${passkey.lastUsedAt}`} `;
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Remove';
    remove.addEventListener('click', () => {
      status('');
      passkeys
        .remove(passkey.id)
        .then(() => status('Passkey removed.'))
        .catch((error) => status(explain(error), error))
        .finally(render);
    });
    item.append(remove);
    list.append(item);
  }
}

$('demo').addEventListener('submit', (event) => {
  event.preventDefault();
  void api('POST', '/api/demo-account', { name: $('demo-name').value }).then(render);
});
$('sign-out').addEventListener('click', () => void api('POST', '/api/sign-out').then(render));
$('add').addEventListener('click', () => {
  status('');
  passkeys
    .register(`Passkey ${new Date().toISOString().slice(0, 10)}`)
    .then(() => status('Passkey added.'))
    .catch((error) => status(explain(error), error))
    .finally(render);
});
$('sign-in').addEventListener('click', () => {
  status('');
  passkeys
    .signIn()
    .then(() => status('Signed in.'))
    .catch((error) => status(explain(error), error))
    .finally(render);
});

await render();
document.documentElement.dataset.ready = 'true';

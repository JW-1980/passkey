// Everything this page does with passkeys: window.Passkey comes from the script tag above this
// one. The two calls that matter are Passkey.signIn() and Passkey.register().
(() => {
  const status = document.getElementById('status');
  const say = (text) => {
    status.textContent = text;
  };

  // The library gives codes, the application its own text. `cancelled` is not an error.
  const explain = (error) => {
    if (!Passkey.isPasskeyError(error)) return 'Something went wrong.';
    switch (error.code) {
      case 'cancelled':
        return 'The passkey prompt was closed.';
      case 'unsupported':
        return 'This browser does not support passkeys.';
      case 'already_registered':
        return 'This device already has a passkey for this account.';
      case 'server':
        return error.status === 401 ? 'This passkey was not accepted.' : 'The server refused the request.';
      default:
        return 'The passkey could not be used.';
    }
  };

  // Adding and removing need a fresh confirmation: ask for the passkey once, then try again.
  async function confirmed(action) {
    try {
      return await action();
    } catch (error) {
      if (!Passkey.isPasskeyError(error) || error.serverCode !== 'reauthentication_required') throw error;
      await Passkey.signIn();
      return action();
    }
  }

  async function showPasskeys() {
    const list = document.getElementById('list');
    const items = (await Passkey.list()).map((passkey) => {
      const item = document.createElement('li');
      item.textContent = `${passkey.name} (${passkey.lastUsedAt === null ? 'never used' : `last used ${passkey.lastUsedAt}`})`;
      return item;
    });
    list.replaceChildren(...items);
  }

  document.getElementById('sign-in')?.addEventListener('click', async () => {
    try {
      await Passkey.signIn();
      window.location.reload();
    } catch (error) {
      say(explain(error));
    }
  });

  document.getElementById('add')?.addEventListener('click', async () => {
    try {
      await confirmed(() => Passkey.register({ name: 'This device' }));
      say('Passkey added.');
      await showPasskeys();
    } catch (error) {
      say(explain(error));
    }
  });

  if (document.getElementById('list')) {
    showPasskeys().catch((error) => say(explain(error)));
  }
})();

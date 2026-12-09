## Default Permission

Allows the high-level passkey commands: asking what works on this device, signing in,
re-confirming and registering with the platform's passkeys, managing the account's passkeys, and
signing in through the system browser.

The raw `create` and `get` commands, which hand any options a page supplies to the platform's
passkey API, are not part of it: allow them with `passkey:raw-authenticator` where a page needs
them (a webview that drives the authenticator itself through `bridgeAuthenticator`).

The address the system browser opens is the plugin's configuration; no command accepts one.

#### This default permission set includes the following:

- `allow-support`
- `allow-sign-in`
- `allow-register`
- `allow-list`
- `allow-reconfirm`
- `allow-rename`
- `allow-remove`
- `allow-browser-sign-in`
- `allow-begin-browser-sign-in`
- `allow-finish-browser-sign-in`
- `allow-cancel-browser-sign-in`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`passkey:allow-begin-browser-sign-in`

</td>
<td>

Enables the begin_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-begin-browser-sign-in`

</td>
<td>

Denies the begin_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-browser-sign-in`

</td>
<td>

Enables the browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-browser-sign-in`

</td>
<td>

Denies the browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-cancel-browser-sign-in`

</td>
<td>

Enables the cancel_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-cancel-browser-sign-in`

</td>
<td>

Denies the cancel_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-create`

</td>
<td>

Enables the create command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-create`

</td>
<td>

Denies the create command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-finish-browser-sign-in`

</td>
<td>

Enables the finish_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-finish-browser-sign-in`

</td>
<td>

Denies the finish_browser_sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-get`

</td>
<td>

Enables the get command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-get`

</td>
<td>

Denies the get command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-list`

</td>
<td>

Enables the list command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-list`

</td>
<td>

Denies the list command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-reconfirm`

</td>
<td>

Enables the reconfirm command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-reconfirm`

</td>
<td>

Denies the reconfirm command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-register`

</td>
<td>

Enables the register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-register`

</td>
<td>

Denies the register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-remove`

</td>
<td>

Enables the remove command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-remove`

</td>
<td>

Denies the remove command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-rename`

</td>
<td>

Enables the rename command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-rename`

</td>
<td>

Denies the rename command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-sign-in`

</td>
<td>

Enables the sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-sign-in`

</td>
<td>

Denies the sign_in command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:allow-support`

</td>
<td>

Enables the support command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:deny-support`

</td>
<td>

Denies the support command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`passkey:raw-authenticator`

</td>
<td>

Allows the raw `create` and `get` commands: they pass WebAuthn options that the page supplies
straight to the platform's passkey API and return the answer, with nothing going to the server.
They are not in the default permission set. Allow them only for a webview that drives the
authenticator itself.


</td>
</tr>
</table>

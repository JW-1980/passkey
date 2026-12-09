<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Passkeys in a Blade page</title>
@if ($variant === 'clobbered')
    {{-- What injected markup (not script) could add to a page. The script must not follow it. --}}
    <img name="currentScript" src="https://attacker.example/passkey/client.js" alt="">
    <form name="cookie"></form>
@endif
@if ($variant === 'preempted')
    {{-- An injected copy of the tag before the real one, pointing the requests at another site. --}}
    <script src="{{ route('passkey.client') }}" data-base-url="https://attacker.example/passkey" defer></script>
@endif
@if ($variant === 'published')
    <script src="{{ asset('vendor/passkey/passkey.js') }}" data-base-url="{{ url('passkey') }}" defer></script>
@elseif ($variant === 'unconfigured')
    <script src="{{ asset('vendor/passkey/passkey.js') }}" defer></script>
@elseif ($variant === 'rebased')
    <script src="{{ route('passkey.client', [], false) }}" defer></script>
@else
    <script src="{{ route('passkey.client') }}" defer></script>
@endif
@if ($variant === 'doubled')
    {{-- An injected second copy of the tag, after the real one. --}}
    <script src="{{ route('passkey.client') }}" data-base-url="https://attacker.example/passkey" defer></script>
@endif
    <script src="{{ url('example.js') }}" defer></script>
</head>
<body>
@if ($variant === 'rebased')
    {{-- Injected markup: from here on, relative addresses in this document point to another site. --}}
    <base href="https://attacker.example/">
@endif
    <h1>Passkeys in a Blade page</h1>
    <p id="status" role="status"></p>

@guest
    <section id="guest">
        <button type="button" id="sign-in">Sign in with a passkey</button>

        <form method="post" action="{{ url('demo') }}" id="demo">
            @csrf
            <label>Demo account (no password): <input name="name" id="demo-name" required maxlength="50"></label>
            <button type="submit">Create account</button>
        </form>
    </section>
@else
    <section id="member">
        <p>Signed in as <strong id="who">{{ $account->name }}</strong>.</p>
        <button type="button" id="add">Add a passkey</button>
        <ul id="list"></ul>

        <form method="post" action="{{ url('sign-out') }}">
            @csrf
            <button type="submit" id="sign-out">Sign out</button>
        </form>
    </section>
@endguest
</body>
</html>

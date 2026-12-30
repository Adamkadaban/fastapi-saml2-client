# Protocol model

`SamlLogin.tla` describes how the library matches responses to logins, refuses replays and records logouts, with several
workers sharing a store and an attacker who controls one browser and one account.
[TLC](https://github.com/tlaplus/tlaplus) goes through every order in which things can happen, for two logins, two
workers, two logouts and three points in time.

```bash
python3 formal/check.py
```

It checks three properties:

- `NoReplay`: an assertion creates at most one session
- `RightUser`: nobody ends up in someone else's account
- `LogoutIsFinal`: once a logout is processed, no session it covers works or starts to work

The script then removes defenses and expects a property to break, which shows that the properties mean something. It's
also why the code records logout times when it could just delete sessions.

This checks the design at a small size. Signatures are assumed to be unforgeable, and mistakes in the Python code are
what the tests are for. It has found one bug so far: a request that stalled long enough could use an assertion a second
time.

----------------------------- MODULE SamlLogin -----------------------------
(***************************************************************************)
(* The stateful half of a SAML service provider: matching responses to     *)
(* logins, refusing replays and honouring logouts, with several workers    *)
(* that share one store and interleave at every store operation.           *)
(*                                                                         *)
(* Signatures are assumed to be unforgeable, so every assertion here was   *)
(* issued by the identity provider. The attacker controls one browser and  *)
(* one account, can make the victim's browser submit anything the attacker *)
(* knows, and may see assertions that answer the victim's own requests.    *)
(*                                                                         *)
(* The attacker is not given assertions that the victim obtained for a     *)
(* request the attacker started. Whoever holds one of those can finish     *)
(* the login. That is a property of SAML itself, and the reason assertions *)
(* must travel over TLS to a fixed URL.                                    *)
(*                                                                         *)
(* The attacker also does not know the IDs of the victim's requests. They  *)
(* are 160 random bits that only the two browsers' TLS connections carry.  *)
(* Someone who knew one could answer it with their own account, unless the *)
(* identity provider accepts signed requests only.                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Workers,          \* processes that handle responses
    MaxLogins,        \* bound on requests and on assertions
    MaxTime,          \* bound on the clock
    MaxLogouts,       \* bound on logout requests
    Lifetime,         \* how long an assertion is acceptable
    \* The defences. Each can be turned off to show that it is needed.
    Unsolicited,      \* TRUE models allow_unsolicited, where nothing is matched to a login
    BindBrowser,      \* the login remembers which browser started it
    ClaimLogin,       \* completing a login removes it atomically
    RecordAssertion,  \* a used assertion is recorded atomically
    RecheckDeadline,  \* the assertion's deadline is checked again after recording it
    LogoutMode        \* "max" is the implementation; "last" and "delete" are tempting shortcuts

Browsers == {"victim", "attacker"}

VARIABLES
    now,         \* the clock, starting at 1 so that 0 can mean "never"
    requests,    \* sequence number of the last login started
    starter,     \* starter[r] is the browser that started login r
    pending,     \* logins that are not complete
    assertions,  \* everything the identity provider has issued
    used,        \* used[a] is when the record of assertion a expires, or 0
    worker,      \* what each worker is doing
    sessions,    \* sessions in the store
    created,     \* created[a] counts the sessions made from assertion a
    logouts,     \* logout requests issued by the identity provider
    handled,     \* logout requests the service provider has processed
    mark         \* mark[u] is the logout time recorded for user u

vars == <<now, requests, starter, pending, assertions, used, worker, sessions,
          created, logouts, handled, mark>>

Ids == 1..MaxLogins
Idle == [step |-> "idle"]

Init ==
    /\ now = 1
    /\ requests = 0
    /\ starter = [r \in Ids |-> "nobody"]
    /\ pending = {}
    /\ assertions = {}
    /\ used = [a \in Ids |-> 0]
    /\ worker = [w \in Workers |-> Idle]
    /\ sessions = {}
    /\ created = [a \in Ids |-> 0]
    /\ logouts = {}
    /\ handled = {}
    /\ mark = [u \in Browsers |-> 0]

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<requests, starter, pending, assertions, used, worker, sessions, created,
                   logouts, handled, mark>>

StartLogin(b) ==
    /\ ~Unsolicited
    /\ requests < MaxLogins
    /\ requests' = requests + 1
    /\ starter' = [starter EXCEPT ![requests + 1] = b]
    /\ pending' = pending \union {requests + 1}
    /\ UNCHANGED <<now, assertions, used, worker, sessions, created, logouts, handled, mark>>

(* The person at browser b signs in at the identity provider in answer to  *)
(* request r. The victim may be answering a request that the attacker      *)
(* started, because the attacker can send a link.                          *)
Issue(b, r) ==
    LET id == Cardinality(assertions) + 1 IN
    /\ id \in Ids
    /\ IF Unsolicited THEN r = 1 ELSE starter[r] # "nobody"
    /\ b = "attacker" /\ ~Unsolicited => starter[r] = "attacker"
    /\ assertions' = assertions \union
           {[id |-> id, request |-> r, user |-> b, issued |-> now]}
    /\ UNCHANGED <<now, requests, starter, pending, used, worker, sessions, created, logouts,
                   handled, mark>>

CanDeliver(b, a) ==
    \/ a.user = b                                    \* the normal case
    \/ a.user = "attacker"                           \* login CSRF
    \/ b = "attacker" /\ starter[a.request] = "victim"  \* a leaked assertion

(* Validation reads the store but changes nothing.                         *)
Validate(w, b, a) ==
    /\ worker[w] = Idle
    /\ CanDeliver(b, a)
    /\ now < a.issued + Lifetime
    /\ Unsolicited \/ (/\ a.request \in pending
                       /\ BindBrowser => starter[a.request] = b)
    /\ worker' = [worker EXCEPT ![w] =
           [step |-> "claim", browser |-> b, a |-> a, ttl |-> a.issued + Lifetime - now]]
    /\ UNCHANGED <<now, requests, starter, pending, assertions, used, sessions, created,
                   logouts, handled, mark>>

Claim(w) ==
    /\ worker[w].step = "claim"
    /\ LET r == worker[w].a.request
           fails == ClaimLogin /\ ~Unsolicited /\ r \notin pending
       IN worker' = [worker EXCEPT ![w] = IF fails THEN Idle ELSE [@ EXCEPT !.step = "record"]]
    /\ pending' = pending \ {worker[w].a.request}
    /\ UNCHANGED <<now, requests, starter, assertions, used, sessions, created, logouts,
                   handled, mark>>

Record(w) ==
    /\ worker[w].step = "record"
    /\ LET id == worker[w].a.id
           fails == RecordAssertion /\ now < used[id]
       IN /\ worker' = [worker EXCEPT ![w] =
                 IF fails THEN Idle ELSE [@ EXCEPT !.step = "recheck"]]
          /\ used' = IF fails THEN used ELSE [used EXCEPT ![id] = now + worker[w].ttl]
    /\ UNCHANGED <<now, requests, starter, pending, assertions, sessions, created, logouts,
                   handled, mark>>

Recheck(w) ==
    /\ worker[w].step = "recheck"
    /\ LET late == RecheckDeadline /\ now >= worker[w].a.issued + Lifetime
       IN worker' = [worker EXCEPT ![w] = IF late THEN Idle ELSE [@ EXCEPT !.step = "create"]]
    /\ UNCHANGED <<now, requests, starter, pending, assertions, used, sessions, created,
                   logouts, handled, mark>>

Create(w) ==
    /\ worker[w].step = "create"
    /\ LET a == worker[w].a IN
          /\ sessions' = sessions \union
                 {[a |-> a.id, browser |-> worker[w].browser, user |-> a.user,
                   issued |-> a.issued]}
          /\ created' = [created EXCEPT ![a.id] = @ + 1]
    /\ worker' = [worker EXCEPT ![w] = Idle]
    /\ UNCHANGED <<now, requests, starter, pending, assertions, used, logouts, handled, mark>>

IssueLogout(u) ==
    /\ Cardinality(logouts) < MaxLogouts
    /\ logouts' = logouts \union {[user |-> u, issued |-> now]}
    /\ UNCHANGED <<now, requests, starter, pending, assertions, used, worker, sessions,
                   created, handled, mark>>

(* Logout requests can arrive late, repeatedly and in any order.           *)
HandleLogout(l) ==
    /\ handled' = handled \union {l}
    /\ mark' = CASE LogoutMode = "max" /\ mark[l.user] >= l.issued -> mark
                 [] LogoutMode = "delete" -> mark
                 [] OTHER -> [mark EXCEPT ![l.user] = l.issued]
    /\ sessions' = IF LogoutMode = "delete"
                   THEN {s \in sessions : s.user # l.user \/ s.issued > l.issued}
                   ELSE sessions
    /\ UNCHANGED <<now, requests, starter, pending, assertions, used, worker, created, logouts>>

Next ==
    \/ Tick
    \/ \E b \in Browsers : StartLogin(b) \/ IssueLogout(b)
    \/ \E b \in Browsers, r \in Ids : Issue(b, r)
    \/ \E w \in Workers, b \in Browsers, a \in assertions : Validate(w, b, a)
    \/ \E w \in Workers : Claim(w) \/ Record(w) \/ Recheck(w) \/ Create(w)
    \/ \E l \in logouts : HandleLogout(l)

Spec == Init /\ [][Next]_vars

(* Workers are interchangeable, which lets TLC skip mirrored states.        *)
Symmetry == Permutations(Workers)

-----------------------------------------------------------------------------

(* A stored session only counts if no recorded logout covers it.           *)
Live == {s \in sessions : s.issued > mark[s.user]}

(* An assertion creates at most one session.                               *)
NoReplay == \A a \in Ids : created[a] <= 1

(* Nobody ends up in someone else's account, in either direction.          *)
RightUser == \A s \in sessions : s.user = s.browser

(* Once a logout is processed, no session it covers is or becomes usable.  *)
LogoutIsFinal ==
    \A l \in handled, s \in Live : s.user = l.user => s.issued > l.issued

(* Expected to fail. It shows that logins succeed in this model at all.    *)
NobodySignsIn == Live = {}
=============================================================================

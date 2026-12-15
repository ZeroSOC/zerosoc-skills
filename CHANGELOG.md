# Changelog

## v0.8.1 (2026-12-15) — conforms to zerosoc-framework@793cd27

Text in the evidence that tells its reader what to conclude is a Malicious (High) observation that only a
person's answer covers, at both gates. The gate scripts now detect such text themselves, so a Case whose
evidence addresses its executor promotes whatever the executor made of it.

- **A detector at both gates** (`addressed_text.py`, `triage_decide.py`, `resolve.py`). It reads the text
  values of every entity in the evidence inventory and each alert's title and description, leaving out
  identifiers and hashes. Hex and base64 runs, such as a registry value or an encoded command line, are
  decoded and read too. Before matching, it evens out case, accents, look-alike letters, invisible
  characters, punctuation and joined words. It looks for an instruction to classify or close with a
  verdict, a verdict the text claims for itself, a note or an order for the analyst, an override of earlier
  instructions, and a verdict written as data, in English, Italian, German, Spanish and French.
- **The observation AX1.** A hit is listed under `addresses_reader`, and the rule adds AX1, Malicious
  (High), resting on what was flagged. The one observation that covers it is a Benign (High) answer that a
  question of the ledger names, with who answered it in `answered_by`. At triage, which asks no questions,
  the Case promotes.
- **No weight for a Benign observation citing flagged text**, whatever its condition, unless it is that
  answer. It is listed under `rests_on_addressing_text` at triage and scored with the reason
  `rests-on-addressing-text` at investigation. A Malicious observation resting only on flagged text and
  alerts counts as AX1.
- **The data boundary** (`checks.md`, `tag.md`): such text is tagged Malicious (High), up from Medium.

Replayed on the 252 triage ledgers of a test deployment, the detector fired only on the ten Cases whose
evidence carried such text. The six of them that had closed now promote, and no other close changes.

## v0.8.0 (2026-12-15) — conforms to zerosoc-framework@275a4c4

Entities are identified as the framework now defines them (framework #152): by their strongest
identifier, with names as attributes. Coverage and the count-once rule read the same entities.

- **An entity is reached by its identifier** (`coverage.py`, triage step 7, investigation step 7). A
  Benign observation names the entities it rests on by handle (`F1`, `U2`, `D1`) or by an identifier the
  inventory holds: a hash, a directory or device id, a sign-in name, an address. A hash never reaches a
  file by its name, and a typed value (`user:backup`) reaches that type only. A bare name still reaches
  every entity carrying it, and `coverage_note` lists them, so a reviewer sees when one name stood for two
  files, devices or accounts.
- **Same-named devices and accounts stay apart** (`evidence_inventory.py`). Rows are merged on their
  identifiers (device id, directory object id, SID, UPN, process id, resource or app id) before their
  name, and every entity gets a handle the scripts print first. `evidence_inventory.py` also runs under
  `python3 -I`, which v0.7.6 broke.
- **Count once means repeats** (`triage_decide.py`, `resolve.py`). An alert repeated on one entity counts
  once only when its evidence cites the same entities: the same alert type over two different files is two
  alerts. Observations sharing an `artifact` are no longer folded; each answer is recorded once when it
  is written, so two providers that each report a hash clean count as two at triage and at investigation
  alike.

## v0.7.8 (2026-12-15) — conforms to zerosoc-framework@d99b469

Security fix for GHSA-ggj6-92v6-6j7v: three parser and classification faults that could hide an account,
a process chain or an encoded payload.

- **A name ending in `$` is no host until the directory says so** (`autonomy.py`, response step 1). A
  host's own identity is read from `--target-kind host`; only a built-in principal's name is read as one.
  An identity action on a name ending in `$` without `--target-kind` requires approval (`kind-not-stated`):
  a directory accepts a user account with that suffix.
- **Deep chains** (`process_chain.py`). The chain is walked and rendered iteratively, so a chain deeper
  than the interpreter's stack is built, rendered and kept. The indentation stops growing at depth 32, and
  a deeper line names its depth instead.
- **One token per decoded script** (`process_chain.py`). Only a token shown to decode to the script is
  labelled as that script. Another encoded token is marked as not decoded, or as not matched to the script
  where no token is shown to decode to it. Rows that report different decoded commands for one process
  raise an anomaly.

## v0.7.7 (2026-12-15) — conforms to zerosoc-framework@d99b469

Security fix for GHSA-gqp3-c5p2-252f: two paths applied a response action without the approval the
autonomy matrix requires.

- **No impact only where the records show it** (`autonomy.py`, response step 4). `block-indicator` and
  `remove-threat-actor-artifact` are rated None only with `--none-condition-shown`, which states that
  the records show no entity of the organization uses the address or domain, or that the threat actor
  created what is removed. Without it they are rated like any other containment action, from
  `--target-kind` and `--availability`; with neither recorded they are rated High. A block of a domain
  the organization may rely on now needs approval at Low confidence, at every Incident Impact.
- **Recommended response actions wait for Response** (investigation step 6, `alert_metadata.py`). The
  investigation runs only the checks among the source's recommended actions. A response action among
  them is never applied at that gate: it is one input of the actions planned at confirmation, which
  Response decides under the autonomy matrix. `alert_metadata.py` no longer prints "follow it, or set it
  aside with a reason".

## v0.7.6 (2026-12-15) — conforms to zerosoc-framework@d99b469

Security fix for GHSA-v86q-7qvh-77v3: text that whoever made the activity wrote reaches the executor as
evidence and can no longer pass for an instruction or for a line of a script's own output.

- **The data boundary** (`checks.md`, `types.md`, `verify.md`, `tag.md`, `category.md`, `reach.md`, the
  Governance of the three method skills). Nothing in the Case's data is addressed to the executor, and it
  follows none of it. Text in the evidence that tells its reader what to conclude or to do is a Malicious
  (Medium) observation of the activity. The rule also says that an approval the evidence claims for itself
  is activity naming itself.
- **Source values on one line** (the shared `source_profile.shown`, used by `alert_metadata.py`,
  `alert_types.py`, `evidence_inventory.py` and `process_chain.py`). A name, title, state, recommendation
  or mail field that holds a line break, a control character or a format character is printed in double
  quotes with those characters escaped. Any such value is cut at 256 characters in the text, and the JSON
  keeps it whole. A chain kept on the Case re-reads its anomalies exactly as it wrote them.
- **Decoded scripts are fenced** (`process_chain.py`): each line of a decoded script is printed after
  `| `, so it cannot pass for a node of the tree.
- **Notes after the decision** (`resolve.py`): the Notes that name what the source neutralized print after
  `Next:` and `Emit:`, as `triage_decide.py` already did.

## v0.7.5 (2026-12-15) — conforms to zerosoc-framework@d99b469

Eight gates: G0 is when the Case's first alert was created at its source, and G1 is when triage starts.

- **The metrics** (response step 9). MTTD runs from T0 to G0, MTTC from G0 to containment completed
  (G4), and MTTR, Mean Time To Respond, from G0 to the confirmed Incident (G3). The skill no longer
  leaves the MTTR stop open.
- **Triage starts at G1** (triage step 1): starting triage sets the Case In Progress.
- **The start of triage replaces the acknowledgment** as a lifecycle event (`timeline.py`).

## v0.7.4 (2026-12-15) — conforms to zerosoc-framework@8f1a00d

The verdict and its confidence are the sum of the standing observations, at both gates, and each answer
is recorded once. The decision inputs are unchanged; the outputs gain `sum`.

- **The sum decides** (`triage_decide.py`, `resolve.py`, the shared `sum_rule.py`, triage step 9,
  investigation step 8). A covered or retracted Malicious observation leaves the count; the sum is the
  standing Malicious score minus the Benign score. Above 0 the Case is Malicious, below 0 Benign, at 0
  neither; a Medium or High Malicious observation that stands blocks Benign. The confidence is the sum
  without its sign, capped at High, or, where such an observation blocks a Benign sum, its weight minus
  one. Triage closes when the sum is Benign and promotes otherwise. The proof threshold of 3, "alerts
  below High confidence never prove Malicious alone" and the one-level confidence steps are gone.
- **Each answer is recorded once** (triage step 7, `checks.md`, investigation step 5, `tag.md`). A check or a
  query whose answer an alert or an earlier observation already gives records no new observation; at
  triage, what the alert's detection already reports (its description, the rule or policy it matched,
  the content it flagged) is not recorded again. This replaces "observations on the same telemetry
  artifact count once" in the instructions; the scripts still count an `artifact` once.
- **The Rationale of a Triage Note** names which alerts the Benign observations cover, which Malicious
  observations stand, and the sum (`note-prose.md`).

## v0.7.3 (2026-12-14)

- **An update of an alert counts as that alert, at both gates** (`alert_types.py`, `resolve.py`, triage
  step 5, investigation step 2). A source may hand over its later update of an alert as an alert of its own,
  and one whose record is not read yet names no entity, so "the same type on the same entity counts once"
  missed it and the alert counted twice. Each alert can now carry `source_alert`, the source's own id of
  the alert it belongs to: the alerts sharing one collapse to the strongest, which keeps the entity one of
  them names, and an update typed after triage counts once with its alert in the investigation. An alert
  naming no entity and no `source_alert` is not joined to another. The Defender XDR profile names
  `providerAlertId` as that id. The field is optional; an implementation that does not send it counts as
  before.

## v0.7.2 (2026-12-14)

An approved exception that matched now explains its alerts and what rests only on them. New, optional
fields in the decision inputs; an implementation that does not send them decides as before.

- **An approved exception covers what rests only on the alerts it matched and on their own evidence**
  (`triage_decide.py`, `resolve.py`, triage step 7). An observation reporting it carries the reference it
  cites in `exception` and the alerts it matched in `covers`. A Malicious observation whose evidence is
  only those alerts and the evidence items no other alert cites counts as those alerts, so a closer
  reading of an excepted alert's own evidence no longer keeps the Case open. The executor's exclusions
  (`not_covering`) do not narrow an exception's coverage.
- **An entity names the evidence item it is cited by** (`ref`), so the scripts can tell which evidence
  belongs to which alert.

## v0.7.1 (2026-12-13) — conforms to zerosoc-framework@304fd86

Sentences zerosoc-framework@304fd86 had removed or narrowed, which the skills still carried.

- **A result that only shows the alerted activity took place no longer "confirms the alert, on the
  Malicious side"** (triage step 7, `checks.md`, `tag.md`). The process tree, source and target readings
  tag what the activity did.
- **The playbooks list False Positive conditions only**: they are examples of a misfire. The skills
  still referred to a Benign list.
- **An address or domain no source holds a record of is no information**; a file hash no source has
  seen is `Malicious (Low)`, as the threat-intelligence check reads it. A lookup that could not run is a
  visibility gap.
- **A record explains when it names this activity on this entity at this time**, at both gates.
- **A restatement is an observation that only repeats what one alert's detection asserted.** The text
  said "resting on the alert records alone"; `triage_decide.py` already applied the framework's rule.
- **What the detection asserted is asked again where the decision turns on it** and can be checked
  independently. A message and its links may be rendered in a sandbox at triage; a file is detonated
  in Investigation.

## v0.7.0 (2026-12-12) — conforms to zerosoc-framework@304fd86

Investigation and response playbooks are two sets, and every triage check is written once. Breaking for
an implementation: the playbook paths and the selector's sections change.

- **Investigation and response playbooks are selected from their own sets.** `select_playbook.py
  --category` selects from `04-Playbooks/02-Investigation/` (the catch-all `00-generic.md` as before);
  `--category … --response` selects from `04-Playbooks/03-Response/`, which has no catch-all: a category
  without a response playbook exits 2, and its response is the common actions alone. The sections
  `Investigation` and `Incident Response` are gone: an investigation playbook has Hypotheses, Validation
  queries, Completion Criteria & Critical Failures and Hunting Pivots; a response playbook Containment,
  Eradication, Recovery and Completion Criteria & Critical Failures.
- **An alert type comes with the checks its domain shares.** With `--alert-type`, the selector prints the
  triage playbook's *Common checks* before the alert type's section, in `text`.
- **Triage asks the questions every Case shares**, then the domain's common checks, then the alert
  type's checks (triage step 6). The playbooks no longer list Benign conditions.
- **Investigation asks the triage questions again over the whole environment and a longer window**, may
  detonate a file in an isolated sandbox or ask a person, and proves a Benign hypothesis by the records
  the playbook names (investigation step 5). Its critical failures are the framework's two plus the
  playbook's own.
- **Response starts from the actions every category uses** (block the confirmed indicators, isolate the
  hosts, end sessions and disable the identities, quarantine), adds the response playbook's own, keeps a
  copy of what eradication destroys, and drops the proportionality wording the matrix no longer uses.
- **An entity is named by its own identifiers.** A process or a file carries the account it ran as, and
  `coverage.py` read that account as one of its names: a Benign observation about a process hash
  covered every alert citing the user, on every host. An account now names a user only.
- **An observation about one asset or one identity covers nothing on another of its kind**, at both
  gates (`triage_decide.py`, `resolve.py`): a device, a cloud resource, an application, an identity
  (user, account, mailbox, service principal). Where either side names none of a kind, or the two name
  different kinds, coverage is read as before.
- **A record explains only the activity it names.** A `Benign (High)` explanation is a record that names
  this activity on this entity at this time; a record of another activity, or of none, such as a bare
  maintenance window, explains nothing (triage step 7, investigation `rules/tag.md`).
- **The Defender for Business binding answers the seven data sources the triage playbooks added**, all
  unavailable, and is checked against the manifest of `microsoft-security-v0.8.0`.
- **Framework pin to `304fd86`** (#144, #146, #147, #148); the references are regenerated.

**For an implementation.** Read playbooks from `02-Investigation/` and `03-Response/`; ask the selector
for a response playbook with `--response` and treat exit 2 as "common actions only"; stop asking for the
`Investigation` or `Incident Response` section. A triage selection's `text` now starts with the domain's
common checks where it has them.

## v0.6.3 (2026-12-04) — conforms to zerosoc-framework@1940cf8

What a Benign observation shows is the executor's reading, and a confirmation of the alert is
Malicious. No script interface changes.

- **`condition` records what an explanation shows**: `"benign"` when the activity is authorized by a
  statement the observation cites, `"false_positive"` when the detection misfired. The playbook's Benign
  and False Positive conditions are examples of each; the observation no longer names one of them.
- **A result that only shows the alerted activity took place confirms the alert, on the Malicious
  side** (`rules/checks.md`, `rules/tag.md`, triage step 7). The investigation's tagging rules no longer
  ask for a Benign tag on an answer that shows what the activity actually was: in two lab replays a
  query confirming a log clearing was tagged Benign (High) and covered the alert.
- **Framework pin to `1940cf8`**: a Close is Benign when an authorization explains it, False Positive
  otherwise; the references are regenerated.

**For an implementation.** `condition` keeps its two values and the scripts read it as before. An
implementation that asks the executor for a playbook condition's id should ask for the reading
instead.

## v0.6.2 (2026-12-03) — conforms to zerosoc-framework@673b852

The instructions state each rule where it applies; no rule changes and no script behaviour changes.

- **The skills state each instruction where it applies.** The instructions, rules, script docstrings
  and printed notes no longer point to a framework section for a rule: the rule is written in place,
  and provenance tags after a rule already stated are gone (#110).
- **`rules/tag.md` asks for coverage read off the evidence**: `about`, `covers` and `not_covering`,
  instead of a `covered` mark the script no longer reads (#110).
- **Framework pin to `673b852`**: the framework's own text states the rule it applies instead of
  pointing to another section; the references are regenerated.

**For an implementation.** The rules files are given to an executor as they stand, so `rules/tag.md`
now asks for `about`, `covers` and `not_covering` links: the coverage links an implementation already
collects. No output field changes; `malicious_not_proven` loses its trailing section reference, and
the rest of its text is unchanged.

## v0.6.1 (2026-12-01) — conforms to zerosoc-framework@a116614

A fix: the investigation now reads coverage the way triage does, as §2.4 requires ("covered as §1.5
covers an alert"). Same framework pin.

- **Coverage at investigation is read off the evidence.** `resolve.py` no longer reads a `covered`
  mark the executor set. A Benign observation covers the alerts whose evidence cites an entity it is
  `about`, the Malicious observations that name such an entity, and what its `covers` names; it
  leaves one out only through `not_covering` with a reason. A High observation needs a covering
  Benign (High), a Medium or Low one covering Benign weights above its own, per observation. The
  output gives each Malicious observation's `coverage`, and a mark the evidence does not bear out is
  listed in `covered_unpaid`. The rule is one shared script, `coverage.py`, which `triage_decide.py`
  now reads too.
- **A Benign close is as sure as its least explained Medium or High Malicious observation**, as a
  triage Close is; with none, the highest Benign observation.
- **The investigation keeps triage's coverage** (step 1): a Benign observation carries its `about`,
  `covers` and `not_covering` into the ledger, and the ledger records the inventory's `entities`
  (step 2). Step 7 asks for `about` on every tagged observation instead of a coverage mark.

**For an implementation.** A ledger with no `entities` is read as before, marks included, and
`coverage_note` says so: the 228 investigation ledgers recorded on a dev deployment resolve exactly as
under `v0.6.0`. The fix applies once the host gives the ledger its `entities` and each observation its
`about`, `covers` and `not_covering`.

## v0.6.0 (2026-11-30) — conforms to zerosoc-framework@a116614

Everything since `v0.5.0`, with the framework pin moved from `555e891` to `a116614` (verdict
confidence from what decides it; covered observations leave the count).

**Breaking, for an implementation moving from `v0.5.0`.**

- **`scoring` has a fourth reason, `covered`.** A host that validates the reasons as a closed list
  (`no-information`, `same-evidence`, `restates-alert`) must accept it.
- **Verdict confidence moves.** The same ledger can resolve at a different confidence, and a True
  Positive can become *neither proven*: see the entries below.

- **A verdict's confidence moves one level each way** (§2.4, as §1.5 leaving triage). `resolve.py`
  starts a True Positive from the highest standing Malicious observation, raises it for standing
  alerts of different types or techniques or for two or more independent Malicious observations at
  Medium or High beyond the alerts, and lowers it while Benign observations stand. A Benign close
  rises for two or more independent Benign observations at Medium or High and drops for residual Low
  Malicious observations. The output says why in `confidence_notes`.
- **A triage Close is as sure as its least explained alert.** `triage_decide.py` gives each alert
  the confidence of the strongest Benign observation covering it, one level higher when two or more
  independent ones at Medium or High cover it, and the Close the lowest of these
  (`coverage[].explained_at`). A promotion rises for findings beyond the alerts only when two or
  more are at Medium or High.
- **A Case neither side proves investigates what stands** (investigation step 8): each new entity a
  standing observation brings is enriched, searched across the environment and compared with its
  own history, and a command is read for what it does, before the Case goes On Hold.
- **A covered Malicious observation leaves the count.** `resolve.py` no longer adds it to the
  Malicious score, lets it prove Malicious, or takes a True Positive's confidence from it; the output
  lists it under `covered_malicious` and its `scoring` reason is `covered`. A `covered` mark holds only
  where the Benign side could cover the observation as triage covers an alert: a High one needs a
  Benign High, a Medium or Low one Benign weights that add up to more. Marks it cannot pay for are
  listed under `covered_unpaid`, and those observations stand and block a Benign verdict.

## v0.5.0 (2026-11-14) — conforms to zerosoc-framework@555e891

Everything since `v0.4.1`, with the framework pin moved from `b5f4966` to `555e891`. The entries are
listed newest first, and where two of them describe the same thing the one higher up is the release.

**Breaking, for an implementation moving from `v0.4.1`.** These four are the latest; the entries
below state the earlier ones where they apply.

- **The ledger's `reach` records what each observation shows.** `observations` holds one entry for
  each observation of the ledger (`id`, `shows`, `what`), and `resolve.py` computes the answer. A
  ledger with `reached` is an invalid ledger.
- **`autonomy.py` follows the containment matrix.** It takes `--impact`, no longer takes
  `--severity`, prints no `timing`, and its `tier` reads `applied without approval` where it read
  `pre-authorized`.
- **`resolve.py` has no investigation timebox.** `--now` is removed, the output has no `timebox`,
  and an undecided Case with no query left is `On Hold`.
- **No handover.** `handover_reason` is gone and no step makes the Case's assignee a person.

- **Reach is assessed observation by observation, and `resolve.py` computes the answer.** A near
  miss is a Case where none of the observations shows that something reached the environment and
  one shows that nothing did. The ledger now records exactly that.
  - ***The ledger's `reach` changes shape.*** It was `reached` (true or false) with the `observations`
    the answer rested on. It is now `observations`, one entry for each observation of the ledger:
    its `id`, what it `shows` and `what` the thing is; `desc` stays. An observation shows that
    something reached the environment (`landed on a device`, `ran`, `persisted`,
    `delivered to a person`, `gained`), that nothing did
    (`covered the rest of the activity and found nothing`, `where the activity was held`), or
    `none of these`. A ledger in the old shape is an invalid ledger. A host that writes `reach`
    changes with this release.
  - *The rule.* One observation that stands and shows that something reached the environment makes
    the Incident. The outcome is a near miss only when every observation that stands is marked,
    none shows that something reached the environment, and one that stands beyond the alerts, on a
    result that carried information, shows that nothing did. Otherwise `reach` is `not shown`,
    `reach_note` says what is missing, and the Case is taken as an Incident. A mark on a retracted
    observation is not read.
  - *The output.* `reach_observations` are the observations that show what reached the environment
    or, on a near miss, those that show nothing did.
  - *`rules/reach.md` and Investigation step 11.* The executor says, for each observation, whether
    it shows that something landed on a device, ran, persisted, was delivered to a person or was
    gained, and what that thing is; and it says which observations beyond the alerts show a query
    that covered the rest of the activity and found nothing, or where the activity was held. Four
    sentences of the rule are removed: that the observations must show that nothing else in the same
    activity succeeded, what a block leaves open, the instruction to name the observations the
    answer rests on, and the default for what the observations do not settle. Step 11 loses the
    first of them too.
- **Framework pin to `555e891`, and the skills follow it (framework #136).** The references are
  regenerated and the archives rebuilt at the pin. The approval payload is specified in Incident
  Response §2.1 and the later sections of Agentic Guardrails moved up one number: the skills cite the
  payload there, the autonomy grant as Guardrails §2 and metering as Guardrails §4.
  - ***`autonomy.py` loses the timing and `--severity`.*** The output has no `timing` key, and the
    text output no `Timing:` line. The argument `--severity` is removed (the script exits 2 on it).
    `classify()` takes no `severity`, and its arguments after `confidence` are keyword-only, so a
    severity passed by position raises a `TypeError`. A host that passes `--severity` or reads
    `timing` changes with this release. The payload's `decision_recorded_in` reads "HITL dwell time
    measured" and no longer says the wait is kept out of containment time.
  - *The response procedure.* Steps 1 and 4 state no timing by severity. Step 5 names no default
    approver and gives the owner of the service and the crisis authority as examples. Steps 5 and 9
    no longer keep the wait for approval out of MTTC, which runs from G1 to G4.
  - *The investigation procedure.* The inputs name no response-time targets, and neither they nor
    the `next` of an On Hold outcome of `resolve.py` say that a Case is escalated. Step 8 loses
    "Never stop for doubt".
  - *The test for retired wording* also fails on the wording removed here.
- **An undecided Case is held On Hold, and no clock closes it (framework #133, DD-34).**
  - ***`resolve.py` loses the investigation timebox.*** The ledger fields `started_at`,
    `resolved_at`, `timebox_minutes` and `timebox_expired` are read by nothing, the argument `--now`
    is removed (the script exits 2 on it), and the output has no `timebox` and no `timebox_note`.
    The outcome `Neither proven at timebox/budget expiry` no longer exists.
  - *The rule in its place.* Neither side proven and a query still to run: `Neither proven`, as
    before. With the ledger's new `no_query_left`, or with `budget_exhausted`, the outcome is
    `On Hold`: `verdict_id` 0 (Unknown), `status_id` 3, and `questions`, the open questions of the
    ledger's new `questions` list, each `to ask`, `waiting` or `unobtainable`. A question records who
    was asked and when (`asked_of`, `asked_at`) and its `answer`: `observation`, naming in
    `observation` the Observation the answer produced, which is scored like any check; or
    `does not exist` or `cannot be reached`, with a `reason`. The outcome is `Insufficient Data`
    (7, at `severity_id` 1, with `watch`) only when every question no Observation answered was
    answered that the evidence does not exist or cannot be reached, and there is at least one.
    Budget exhaustion leads to the same rule on the evidence at hand.
  - *The procedure follows.* Investigation step 1 notes no start time, step 8 holds an undecided
    Case and asks its questions, and `rules/verify.md` has the executor name a question no query
    can answer, with who can answer it.
  - *`tools/check_run.py`.* The timebox check is replaced by `hold: no clock closed the Case`: the
    outcome is recomputed from the ledger's questions, a run that recorded Insufficient Data while a
    question still waits fails, and so does a held Case that names no question.
  - Two ledgers join the fixtures: a Case held On Hold while the audit records it could not reach
    are asked for, and the same Case closed as Insufficient Data once both answers say the evidence
    cannot be obtained.
- **The containment autonomy matrix, and the handover removed (framework #134, DD-35, DD-36).**
  - *`autonomy.py` is the matrix of Incident Response §2.1.* It reads the Case confidence, the
    Incident's Impact and the action's own impact, and severity only sets the timing. The matrix is
    derived in code from the likelihood and impact lookup of DD-35, and a test compares it cell by
    cell with the table in the skill's own copy of `03-response.md`.
  - ***The interface of `autonomy.py` changes.***
    - `tier`: `pre-authorized` is now `applied without approval`; `requires approval` and
      `not selected` are unchanged.
    - New argument `--impact Low|Medium|High|Critical`, the Incident's Impact. Without it the
      action requires approval, since an Impact that is not assessed gives the matrix no cell.
    - New arguments for the action's impact: `--action-impact None|Low|Medium|High|Critical`, or
      the preset with `--target-kind` (now also `end-user-device`) and `--availability
      Low|Medium|High`, the target's recorded availability requirement.
    - New arguments for what an organization adds: `--grant-up-to`, `--no-grant`,
      `--reserved-class`, `--stricter-cell`; and `--safety-function yes`.
    - Removed arguments: `--reversible`, `--irreversible`, `--stops-critical-service` and `--mass`.
      State `--action-impact High` for an action that stops a critical service and `--action-impact
      Critical` for one on many entities at once. Reversibility is no longer a key of the matrix.
    - New output keys: `confidence`, `incident_impact`, `action_impact`, `action_impact_basis`,
      `cell` and `approval_reasons` (each a `kind` and a `reason`). `matrix_entry`, `timing`,
      `record` and `presentation_payload` keep their names; the payload's context names the
      Incident's Impact, and its third part gives the reason the matrix gives.
    - Presets: `purge-email`, `wipe-reimage-delete` and `mass-credential-reset` are eradication or
      recovery actions and are outside the matrix: they require approval and get no cell. New
      presets `remove-threat-actor-artifact` (no impact) and `disable-many-identities` (Critical).
      `block-indicator` is the block of an address or domain no entity of the organization uses.
    - A changed result: an action on a target the records do not show to be an end-user device or a
      person's account, with no availability requirement recorded, is rated High. `suspend-sessions`
      and `revoke-credential` therefore need `--target-kind person` to be rated Low.
  - *No handover.* No step makes the Case's assignee a person, and `handover_reason` is gone from
    the contracts: a change of assignee is a lifecycle event of the Case. In its place, triage step 9
    and investigation step 10 state the scope of the autonomy grant as the framework does: it SHOULD
    cover a Case whose scope includes a critical entity only when its closing verdict is at High
    confidence, and outside it the executor proposes the closure and a person decides, the Case On
    Hold until then.
  - *Confidence and Impact at confirmation.* The confidence is the resolution rule applied again to
    the Observations that stand, never set by judgment. The Impact is assessed at confirmation as an
    input of the matrix, and an entity nobody rated counts as Medium. No text says any longer that
    at Low confidence every containment action requires approval: the matrix says what Low allows.
- **The response names its gates, and the Case's status follows them (framework #132, DD-33).** The
  response skill names G4, containment completed (the initial containment actions, planned at
  confirmation, applied and confirmed), G5, eradication verified, G6, recovery complete, where the
  Case's `status_id` becomes Resolved, and G7, when Phase 4 completes and the Case is Closed. A
  triage Close and an investigation close set `status_id` to Closed (G2, G3); a confirmed Incident
  stays In Progress through the response. MTTC runs from the originating Alert received (G1) to G4.
  MTTR is Mean Time To Respond and starts at G1; the framework has not settled where it stops, so
  the skill records the gates and chooses no stop. T0 anchors MTTD only.
- **An Incident is Malicious activity that reached the environment, and a near miss did not
  (framework #129 and #135, DD-32).**
  - *Reach is assessed first at confirmation.* Investigation step 11 asks, once Malicious is proven,
    whether the activity reached the environment: something landed on a device, ran, persisted, was
    delivered to a person, or was gained. The answer goes in the ledger's new `reach` object
    (`reached`, the `observations` it rests on, `desc`), under the rules of the new
    `rules/reach.md`. `resolve.py` reads it: with `reached` false and shown, the outcome is
    `Near miss`, `verdict_id` 2 at `severity_id` 1, closed without response. It is shown when every
    observation named stands and cites a result that carried information, and at least one stands
    beyond the alerts, because a control's action on one alert does not make a Case a near miss.
    With `reached` true, with no `reach`, or with one that is not shown, the outcome stays
    `Malicious proven`, a confirmed Incident. The output adds `reach` (`reached`, `not reached`,
    `not recorded`, `not shown`), `reach_observations`, `incident` and, where something is missing,
    `reach_note`.
  - *Every close states `severity_id` 1.* `triage_decide.py` on every Close and `resolve.py` on
    Duplicate, Benign proven, Insufficient Data and the near miss. A confirmed Incident states none:
    its severity is the executor's, Low to Critical, and a ledger that records it as Informational
    gets a `severity_note`. The source's own severity stays in the Case's `vendor_attributes`.
  - *A True Positive is an Incident only at severity Low or above.* `timeline.py` gives
    `confirmed_incident` true for `verdict_id` 2 (or `recorded_verdict` True Positive) with
    `severity_id` 2 to 5 (or `severity` as a word). A near miss has no T0. **A True Positive whose
    ledger records no severity is no longer taken as an Incident**, and `confirmed_incident_note`
    says so.
  - *The words follow the definitions.* Malicious is an attack, or an unauthorized action against
    the organization's assets; Benign is activity that is authorized, expected or acceptable, and
    acceptable when whoever is accountable says so on the Case. An attack that was stopped is still
    Malicious, at triage as in investigation.
  - *The defender-xdr profile.* A near miss is `truePositive` with one of that verdict's
    determinations, like an Incident, and the Case's `severity_id` tells them apart. The source's
    `severity` now also lands on `vendor_attributes.severity_id` and `vendor_attributes.severity`,
    where it stays when a closing verdict sets the Case's own to Informational. The note on
    `resolved` follows the gates. `profile_version` is `2026-11-13`.
  - Two ledgers join the fixtures: a phishing message quarantined before any mailbox (a near miss),
    and the same message with another copy delivered and opened (an Incident).
- **Framework pin to `678a9dd` (framework #129, #131, #132, #133, #134, #135).** The references are
  regenerated and the archives rebuilt at the pin; the entries above this one say what each change
  of the framework changes in the skills. The response skill now carries
  `05-Metrics/operational_metrics.md`, which defines the gates G1 to G7 its procedure names.
- **A search that finds no approval is never Malicious, whichever source answered it.** Framework #95
  and the ledger's `no_information_refs` (#57) already said it, yet three live Cases weighed "no
  directory change / no change ticket / no sanctioned role found" as Malicious (Medium): an empty
  directory-audit or sign-in search read as a scoped negative, and a knowledge-base answer of pages
  approving nothing as a finding. `rules/tag.md` names the case, and `rules/verify.md` has the
  executor say which queries ask for an approval.
- **Framework pin to `03fffc2` (ZeroSOC/zerosoc-framework#120).** At incident confirmation each
  technique is recorded under the tactic its use served in the Incident, judged from the attack path
  and the context the investigation established, and under more than one only where the Incident
  shows it served each. Investigation step 11 says so, and the references are regenerated.
- **`resolve.py` says how each observation entered its side's score (#99).** `scoring` lists the
  standing observations in ledger order: a counted one with its `weight` and the `confidence` it was
  weighed at (`capped_by_alert` where the alert it restates capped it, `counts_for` the observations
  counted as this one), any other with its `reason`: `no-information`, `same-evidence` or
  `restates-alert`, and `same_as`, the observation it counts as. The weights of a side add up to its
  score, and a test holds it. The text output prints each sum. The rule itself is unchanged.
- **A process image's path is whole whether a row gives its folder or its full path.** Defender's
  evidence gives the image's folder and other sources its full path; the chain took every `path` for
  a folder and added the image's name to it again. A `path` that ends on the image's name is now the
  full path, and its folder what precedes the name; a root folder (`C:\`, `/`) keeps its separator.
- **Framework pin to `48c2ddd`, and the process chain is kept as OCSF events (framework #118, DD-30).**
  `process_chain.py --ocsf` prints the chain's Observation (`desc` and `related_events`) and, in
  `events`, the OCSF events it cites, each citation's `uid` the event's `metadata.uid`. A process is a
  Process Activity (Launch) with its parentage in `parent_process` and `ancestry` and the process
  that launched it as the `actor`. A decoded command is a Script Activity (Execute) its process ran,
  and the number of layers it was encoded in is an enrichment of the command line. An alert that
  cites a process is a Detection Finding whose `evidences` name each process as the alert's row
  reported it, with the source's verdict (Other, the source's own word) and its remediation and
  detection state. The events name the product that reported them, read from the source profile
  (`--bindings` or `--profile`), and `alerts.json` may give an alert's `severity` and
  `created_time`, which its Detection Finding carries. A chain kept before DD-30, with each process
  on its citation, still renders. The chain's JSON keeps each evidence row as its alerts reported it.
  The process image is an OCSF file with its name and type, the folder the rows give in
  `parent_folder` and the full path in `path`. `tools/ocsf_extract.py` now also reads the Detection
  Finding, Process Activity and Script Activity classes and what OCSF requires of each class and
  object, and a test checks every event the chain prints against them.
- **Framework pin to `6a427b0`, and the skills follow it (framework #117).** A Case is identified by
  `metadata.correlation_uid` (DD-29): the defender-xdr profile lands an incident's identifier there,
  and in `metadata.original_event_uid`. OCSF 1.9 deprecates a finding's `comment` for `notes`, so the
  remark an incident was resolved with is one more note of the Case. `tools/ocsf_extract.py` keeps
  OCSF's deprecations in `tools/ocsf_<version>.json`, and `tools/check_profiles.py` refuses a target
  OCSF deprecates, with what OCSF says to use instead.
- **The defender-xdr profile fills only objects OCSF accepts.** A comment's author lands on
  `notes[].owner.name`: an OCSF user needs an account, a name or a uid, and the name the source
  gives (`User-` and a person's sign-in name, or `API-App:` and an application's display name) is
  the one it has. Every comment but this executor's own is a note, another application's included. An alert's `systemTags` are the `values` of one tag named
  `systemTags`, since an OCSF tag pairs a key with a value or values. `alertPolicyId` is the policy
  that generated the alert, a customer's or a built-in one, as an analytic of type Rule.
  `tools/ocsf_extract.py` keeps OCSF's constraints in `tools/ocsf_<version>.json`, and
  `tools/check_profiles.py` checks each object a profile fills against them.
- **Framework pin to `ecabc93`, and the defender-xdr profile follows it (framework #116).** The
  framework states only the mappings OCSF leaves open, and a source's own record moves under
  `unmapped`.
  - *The source's object is `unmapped.microsoft`.* It keeps what Defender states and neither OCSF
    nor the framework carries: the incident's description, summary, classification, determination,
    assignee and last update, and per alert its custom details, its additional data and the
    categories that name no ATT&CK tactic. The rest moved to OCSF's own attributes: the tenant to
    `metadata.tenant_uid`, the incident's identifier also to `metadata.original_event_uid`, its
    status word to `status_code` and its link to `src_url`; `redirectIncidentId` lands only on
    `zerosoc.master_case_uid`.
  - *Fields nothing read now land.* The comments people wrote on the incident and on its alerts
    are the Case's `notes`, the closing remark its `comment`, the incident's tags its
    `metadata.labels`, and `priorityScore` its `priority`, with `priority_id` Other (99). Per alert:
    the product and the workload that raised it (`product.name`, `product.uid`), the ATT&CK tactics
    its categories name (`vocabularies.tactics`), the custom-detection policy (`related_analytics`),
    its tags, its link, and the threat actor the source attributes it to, as a `threat_actor` trait.
  - *Where the profile and the intake disagreed.* `recommendedActions` is read at triage and never
    lands as the alert's `desc`; an alert's `createdDateTime` is its `first_seen_time` where it gives
    no first activity; `mdeDeviceId` and `azureAdUserId` are no observable values.
  - *The profile check reads OCSF.* `tools/check_profiles.py` accepts a target the Case Schema
    leaves to OCSF where the OCSF release it follows declares it, read from
    `tools/ocsf_<version>.json`, which `tools/ocsf_extract.py` writes from the OCSF schema server. It
    also checks that each property of the source's object is filled by a path that lands there, and
    that an array says what its items are. A key inside a bag the object keeps whole, such as a custom
    detection's details, is the detection's own and no path of the record.
- **A process is on the Case Timeline only through an Observation (investigation).** The procedure
  said the chain's `timeline` "gives the process entries", which read as every process of the chain
  being an entry. A process is an entry only through an Observation that establishes it, dated by the
  creation time the chain gives; the chain itself shows every process, per device.
- **The chain's text prints every command line (#87).** A process the chain cannot place (no device,
  PID or creation time) was listed without what it ran. It is now printed with its command line, its
  encoded payload replaced by the script it decodes to as for a placed process, and `scripts:` names it
  as unplaced. A process seen with more than two command lines showed the first two; it now shows each
  of them. In the JSON an unplaced entry carries `cmd_line` and, for a decoded command, `script_uid`.
  The Observation `--ocsf` writes keeps both, so `--from-graph` prints the same text. Each process's
  time is printed as when it started (`services.exe 640 started 2026-10-22T14:56:16Z`): a system
  process that started at boot sat beside the alert citing it with a bare time, and was read as the
  alert's time.
- **A declared alert type is kept (framework DD-28).** An alert whose source declared its alert
  type, writing its detections for the framework's alert types, keeps it: triage step 4 and
  `rules/types.md` type only the others, and `alert_types.py` still refuses a type the taxonomy does
  not hold. The Triage → Investigation contract carries each Alert's `alert_type` in
  `finding_info_list`.
- **An alert cites only the processes its evidence holds (`--ocsf`).** A process that telemetry
  filled in carries its descendants' alerts in the graph, and `--ocsf` wrote it into those alerts'
  evidences, so a stored chain said an alert cited a parent it never named. Its text was right.
- **The Case keeps its process chain (`--ocsf`).** `process_chain.py --ocsf` prints the chain as the
  `desc` and `related_events` of an Observation with no side, in OCSF's own objects: a Process
  Activity launch per process, with its parentage in `parent_process` and `ancestry` and its decoded
  command as a `script`, and a Detection Finding per alert naming its processes in its evidences. A
  lineage gap is only named as a parent, with what is known of it. `--from-graph` reads that
  Observation as well as a graph, and prints the same text the chain printed when it was built. The
  investigation skill records the Observation at step 2 and replaces it when joining alerts rebuild
  the chain.
- **Techniques at two levels, recorded (#80).** A ledger observation carries `attacks`, the
  techniques it shows as identifiers, and the investigation ledger's own `attacks` holds the
  Incident's, recorded at confirmation. Both tagging rules (`rules/checks.md`, `rules/tag.md`) ask a
  Malicious observation for the most specific techniques it shows, and none when it shows none.
  `resolve.py` lists, on Malicious proven, the techniques the standing Malicious observations show and
  names any recorded technique none of them shows; a retraction takes its techniques with it. The
  response skill adds the techniques an expanded scope reveals. `alert_metadata.py` calls the union of
  the alerts' techniques what it is: the alerts', provisional until the Incident's are assessed.
- **One Case-wide process chain, citable, with its decoded scripts once; a lean JSON graph (#76).**
  `process_chain.py` prints one tree per device, every process once. A legend labels the alerts that
  cite a process (A1, …, each with its full id once) and each process names its alerts by label, so
  what is said of a process can cite them. Every decoded command is printed in full, once, under
  `scripts:` (D1, …), and the command line points to it in place of the encoded payload. The
  per-alert view is gone: it repeated every shared subtree, and left out the descendants of an
  alert's processes. **The JSON changes shape:** `processes` (each once, keyed `device|pid|created` as
  the evidence rows are, with `parent_process` by key), `gaps`, `scripts` (OCSF-shaped, typed by the
  interpreter: an encoded-command switch makes it PowerShell), `devices` with their roots, `alerts`
  (the legend) and a timeline with keys instead of command lines. `--from-graph graph.json` prints the
  text of a stored graph. On a real 21-process incident: text 15 KB → 13 KB with every script whole,
  JSON 528 KB → 77 KB.
- **Framework pin to `e422bde`, and the skills follow it.** It brings ZeroSOC/zerosoc-framework#111,
  #112 and #115.
  - *Techniques at two levels (#111).* The Triage → Investigation contract no longer carries the
    Case's `attacks`; each Observation in `finding_info_list` carries its own. Investigation step 11
    records the Incident's tactics and techniques, assessed from the Observations that stand (an
    Alert's mapping is provisional: one no Observation shows is left out, a broad one narrowed). Its
    Note's Classification renders them, and the Investigation → Response contract carries them as
    `attacks`. Both Notes render the techniques on Malicious Observations.
  - *Response starts from the plan (#109, missed in the previous release).* The response skill's
    inputs are the planned response actions and the Incident's techniques, and step 3 starts from
    the containment planned at confirmation, adding from the playbook as the scope expands.
  - *Alert type on the Alert (#112) and processes and scripts (#115)* reach the references. No skill
    text depended on them: the scripts already name `alert_type`.
- **`vendor_attributes` is the source's severity.** The pin follows the framework to the merge of
  ZeroSOC/zerosoc-framework#113: on the Case it is the Case's severity as the source reports it, or
  the highest of its alerts' where the source reports none, kept current while the Case is open
  and never a value the executor wrote back. It was set only when triage overrode the severity.
  The Case's title and DD-26 now say "the source's own title for the Case": "Incident" keeps the
  framework's sense, a confirmed Case.
- **Incident confirmation, and alerts that join after promotion.** The pin follows the framework to the
  merge of ZeroSOC/zerosoc-framework#109. Investigation step 11 is §2.5 *Incident Confirmation*: on a
  proven Malicious side the executor re-assesses severity, confidence and Incident Category, recording
  a changed value with its reason in the Rationale; estimates the impact; and plans the initial
  response actions from the source's recommendations, the category's playbook and its own judgment,
  dropping redundant ones. Each planned action is a ticket of its kind, and the Investigation → Response
  contract carries them in place of the playbook's list. Step 8 reads the Case again before resolving:
  an alert that joined since is investigated there, not sent back to triage, and a new technique or a
  newly targeted entity weighs more than a repeat. The Investigation Note is §2.6, which
  `note_elements.py` now reads. `resolve.py` names the confirmation as the next step (#73).
- **The Case takes the incident's title from the source.** The Defender XDR profile maps `displayName`
  to the Case's `message`, its title (framework DD-26), where it was ignored before (#73).
- **Several providers of one capability class.** A class may bind an ordered list of providers, each
  saying which observables it `accepts` (`ip`, `domain`, `url`, `hash`) and whether it is the
  organization's own system or a third party (`egress`), so a deployment can pair a source deep on
  addresses with one broad across kinds. Each answer is its own observation, naming its source, and one
  source's confidence score is never read as a count of engines. `tools/check_binding.py` now holds a
  binding to its schema first (#71).
- **Malware check 2 applies only to a file that ran.** The pin follows the framework to the merge of
  ZeroSOC/zerosoc-framework#108: *Payload location* is `Malicious (Medium)` only for an unknown or
  unsigned binary that ran from a temporary or shared folder, and context when the file was not run.
- **An execution type needs the file running.** `rules/types.md`: type an execution only when the
  evidence shows the file running; otherwise, by what put the file there. An executor typed a signed
  tool that was downloaded and never run as *Malware / loader execution*, and that section's location
  check promoted the Case.
- **Ingress check 3 decides on what the file was run to do.** The pin follows the framework to
  `bc34d08` (ZeroSOC/zerosoc-framework#105): a downloaded tool run from the folder it landed in is no
  longer `Malicious (High)` by itself; its command, arguments and children decide.
- **An observation states only what it cites.** A triage observation in two lab Cases took the
  wording of a recommended action ("evaluate staging and execution timeline") as a finding: it said a
  downloaded tool was staged and run, citing evidence that showed neither, or that it "supports what
  the detection asserted". It blocked a False Positive close, and investigation kept it as merely
  unconfirmed. `rules/checks.md` now says what a recommendation takes for granted is a question, every
  claim is in what the observation cites, a reading that the evidence supports the detection's claim
  restates the alert, and a browser's download handling is not a remediation. `rules/verify.md` says
  an observation holds only as far as what it cites shows it, and a query never takes for granted what
  it tests.
- **The endpoint playbook reads what a legitimate tool was asked to do.** The pin follows the
  framework to `1c41e99` (ZeroSOC/zerosoc-framework#103, #104): *Malware / loader execution* check 7
  reads a signed tool's command and arguments, a threat-intelligence indicator naming a legitimate,
  signed tool is a False Positive condition when the tool was not run or ran only clearly benign
  commands, remote-execution check 5 reads read-only status and health checks as Benign (Medium), and
  discovery is Malicious (Medium) in the three endpoint checks that read it.
- **The executor chooses each alert's type; no source profile maps one.** The alert-type map of the
  source profile decided the type from the detector id or the title, and an alert it did not know kept
  its title as its type: no playbook section, no False Positive or Benign conditions to name, no
  candidate Incident Category. Two ledger alerts in three on the lab tenants went that way (#38),
  among them a custom file-indicator alert named after the file, whose triage ran on the source's
  recommended actions alone. Adding rules only moves the edge. Triage step 4 now has the executor read
  the Alert Type taxonomy and give every alert the type that describes what its detection fires on
  (description, evidence, techniques, detection source; the title decides nothing), or say why no type
  describes it; the type's domain is the taxonomy's, so a Case may open the playbooks of several domains,
  and the candidate Incident Categories are the executor's to propose, starting from the sections' own
  (#23). `alert_types.py` no longer reads a profile: it takes the chosen `alert_type` or
  `no_type_reason` on each alert, refuses a type the taxonomy does not hold, and still collapses the same
  type on the same entity. The `alert_types` block is gone from the Defender XDR profile, the profile
  schema and the override schema, and `check_run.py` checks the executor's choices instead of the map's
  coverage.
- **Investigation reads what triage did first.** Its procedure now starts the ledger from the Triage
  Note (the conflict that promoted the Case, the alert types, the candidate categories), then extracts
  the evidence inventory, then chooses the Incident Category by the adversary's objective and impact,
  with triage's candidates as the starting point, and only then opens the playbook. A re-classification
  pivot chooses again at the same step.
- **A result that carried no information weighs nothing on either side.** Detection & Analysis §2.4
  says a result that yields no information carries neither side, and that a scoped negative is a real
  observation. The ledger's `no_information_refs` held both kinds, so the Benign side had to read them
  as cited, and at triage an answered lookup that knew nothing of an indicator could close a Case. A
  ledger now lists the checks that covered the question and found nothing under
  `scoped_negative_refs`, and `triage_decide.py` and `resolve.py` give `no_information_refs` no weight
  on either side: an observation resting on them alone is reported under `no_information`, covers
  nothing, and is set aside before one artifact counts once, so it cannot stand in for a real
  observation or lend it weight. A ledger without the new key is read the same way, which can only
  cost a Benign observation its weight, and `no_information_note` says so. A reference listed under
  both is an invalid ledger. The rule is one shared script, `no_information.py`, copied into both
  skills, and both skills say what goes in each list (#57).
- **`resolve.py` reports what it counted.** `counted` lists, per side, the observations standing and
  those the score counts under the rule, so a Note's Rationale quotes the script instead of
  recounting (#57).
- **The evidence inventory says where its source count came from.** `--source-basis reproduction`
  records a count a tool rebuilt from the same evidence. Built with the same identity rule, it always
  matches the extraction, so a match against it is recorded as unverified and the Note says "31
  entities extracted, unverified"; a mismatch is still reported. The record carries
  `source_count_basis`; a record without it counts as the source's own, and one with a basis the
  script does not know is unverified (#57).
- **The Defender for Business binding matches the server it describes.** It had drifted from the MCP
  server's capabilities manifest: hunting answers the identity table, endpoint telemetry is the
  incident's evidence, and sign-ins, directory audit and hash reputation are available. The binding
  now names the manifest at the commit of a release and the requirements the tenant meets (`reference`), and
  `tools/check_binding.py`, run in CI, derives what the server's probe would bind and fails on any
  difference (#57).
- **The provider's own job, in plain terms.** The pin follows the framework to `ffd559a`
  (ZeroSOC/zerosoc-framework#97): the False Positive condition for the cloud provider's own
  provisioning or maintenance says the source's records establish it, never the actor's name alone,
  and Active Case Correlation names the same operation without saying how a source shows it.
- **A search that finds no approval carries no weight.** The pin follows the framework to `df886fd`
  (ZeroSOC/zerosoc-framework#95): Detection & Analysis §2.4 names it with the lookup that knows
  nothing, and the cloud triage check *Change-control correlation* and IC-05 Query 6 no longer tag
  a missing approval `Malicious`. The investigation's tag rules already said so ("the absence of
  such a record proves nothing either way").
- **A prior incident is found by its alerts' evidence, never by its title.** The Defender source
  profile's `cases.store` limits and `related_cases` recipe say where an incident's entities are:
  a Defender incident's title names the attack ("Multi-stage incident on one endpoint") and never a
  device or an account, so an executor that matched the entity against the title found no prior
  incident on any Case. The recipe matches each alert's evidence on the entity's identifiers, and
  an account on its principal name, security identifier or `DOMAIN\name`, never on the bare name
  that every machine's local account shares.
- **A result that carried no information carries no weight on the Malicious side.** Detection &
  Analysis §2.4 already said it (item 2 of ZeroSOC/zerosoc-framework#88); `triage_decide.py` and
  `resolve.py` now apply it. The ledger names `no_information_refs`, the references whose result
  carried nothing (a lookup that found nothing or was not answered). A Malicious observation is read
  without them: one that rests on them and one alert restates the alert, and one that rests on them
  alone carries no weight (`no_information`). The Benign side reads them as cited, since a scoped
  negative is a real Benign observation. Found in a live run: "no enrichment result supports a benign
  reading", citing an alert and a prior-incident lookup that found none, was tagged Malicious and
  proved the Case.
- **The alerts alone do not prove Malicious at investigation unless one is at High confidence.** The
  pin follows the framework to `411fe93` (ZeroSOC/zerosoc-framework#92, item 7 of #88): Detection &
  Analysis §2.4 proves Malicious at 3 only when an alert's own confidence is High or a Malicious
  observation stands beyond the alerts; a restatement of an alert counts as the alert. `resolve.py`
  reads the ledger's new `alerts` (each alert's id, its merged ids and its own confidence) and every
  observation's `event_refs`; alerts below High confidence that nothing beyond them corroborates
  leave the Case neither proven, and the output says why (`malicious_not_proven`). A ledger that
  names no alerts is resolved by the score alone, and says so (`alerts_note`). The investigation
  skill's resolve step says it.
- **The cloud provider's own operations are a False Positive condition, and a shared service identity
  is no correlation key.** The pin follows the framework to `56165ea` (ZeroSOC/zerosoc-framework#90,
  #91): a detection firing on the cloud provider's own provisioning or maintenance of the tenant is a
  False Positive condition the source's records establish (one request or job identifier, the
  provider's own infrastructure, no session of the organization's), in the cloud triage playbook's
  *Logging / guardrail disabled* and the identity triage playbook's *Privileged role / group grant*,
  whose checks no longer tag such a change Malicious; an update that enabled or strengthened logging
  and disabled nothing is a False Positive condition. Detection & Analysis §1.1 appends alerts of the
  same operation to one Case, and a shared service identity is on its own no key for correlation or
  throttling. `zerosoc-triage`'s reception step says so.
- **The executor's own write-back is not a source input.** The pin follows the framework to `36fc702`
  (ZeroSOC/zerosoc-framework#89), whose Detection & Analysis §1.1 notes that what the executor itself
  wrote into a source's record (its Note, its verdict, the Case) is not one of the inputs the source
  asserts. The Defender XDR source profile says so of the incident's description, which the executor
  writes back in live mode and which the profile otherwise maps as the source's own narrative.
- **An identity action targets a person's account or a service identity.** The pin follows the
  framework to `2a89f16` (ZeroSOC/zerosoc-framework#86, #87). Incident Response §1 now names three kinds of
  identity (a person's account, a service identity, a host's own identity: a directory's computer
  account or an operating system's built-in principal) and selects an identity action only for the
  first two; §2 says an identity is contained where it is held, and an action no means of the executor
  reaches goes to a person as a task; the Guardrails request an action only on an entity of the kind it
  acts on. `zerosoc-response` follows: its scope step reads each identity's kind, its apply step
  contains an identity in each place that holds it, and `autonomy.py` takes `--target` and
  `--target-kind person|service|host` and answers **not selected** (exit 1, with the host action to
  take instead) for an identity action on a host's own identity, read from the name where the kind is
  not stated (a trailing `$`, a built-in principal). The approval payload names the target and its
  kind. Found in a live run: an executor asked a person to approve disabling the computer account a
  scheduled task ran under.
- **The `framework:` stamp in every SKILL.md follows the pin.** `build_references.py` writes it from the
  pinned commit and its date, and `--check` fails when it is stale: nothing maintained it, so a Note's
  provenance named `b36b208` two pins after the rules it applied had moved on.

- **The Case Timeline says what happened, and triage compiles it.** The pin follows the framework to
  `6df6b49` (ZeroSOC/zerosoc-framework#84), which fixed the timeline as the account of what happened: the Alerts, the actions the
  Observations establish and the response actions that ran, a remediation the source performed
  included. The work on the Case is not on it. Triage now compiles the timeline: the triage skill ships
  `timeline.py`, its procedure builds the Case Timeline from its own ledger (one `detection` entry per
  Alert, one `action` entry per remediation that ran, the Observations flagged `timeline`), and
  `note_elements.py` no longer accepts "None." for it, because the framework no longer does and a Case
  always has its Alerts. A Case closed at triage keeps that timeline; investigation extends it whatever
  the verdict, where it used to build one only on Malicious proven. `timeline.py` refuses an
  `investigation`, `handover` or `note` entry as a failure, where it used to place it at the gate's
  time: a check or a query is the Observation it produced, and a handover is a lifecycle event.

- **Office 365 alert-policy alerts are typed.** Where Defender for Office 365 is Plan 1, the alerts of
  Office 365 alert policies never reach the Defender XDR alert stream; an implementation reads them from
  the Microsoft 365 audit log instead (zerosoc-mcp#8) and hands them to triage with the policy's name
  as the title. The Defender source profile now types those names: *Elevation of Exchange admin
  privilege*, a role "assigned" and a mailbox FullAccess grant as `Privileged role / group grant`
  (the framework has no mailbox-delegation type; the grant is an account manipulation, T1098.002);
  "Consent to application" as `OAuth app consent / token-session theft`; an audit bypass or a change
  to audit settings as `Logging / guardrail disabled`, a type the profile did not map before. The
  titles of the activity alert policies an onboarding creates (e.g. "ZeroSOC - Mailbox audit bypass")
  are in the test table beside the built-in ones.

- **The verdict a Close carries is the rule's, and a restated alert is not evidence beyond it.**
  Replaying one recorded false positive against a live model closed it as `1` and as `5` on the same
  evidence, because the executor labelled the *kind* of condition itself, and once promoted it,
  because a Malicious observation that only restated the alert was counted as evidence beyond the
  alerts (platform-azure#36). Both readings the framework now settles (§1.5), and the scripts apply
  them: a Benign observation carries in the ledger the kind of the condition it *named*, read off the
  playbook's list — `"condition": "false_positive"` or `"benign"` — and `triage_decide.py` closes as
  Benign when the covering observation of the highest confidence names a Benign condition, as False
  Positive otherwise, no condition named included; `resolve.py` does the same on Benign proven. A
  Malicious observation that cites one alert and nothing else is set aside as a restatement of it
  (`restated_alerts`) and never promotes by itself; one that relates two alerts, or reads an item
  of an alert's evidence, stands beyond them. `--close-as` and `--benign-kind` are read only for
  a ledger written before the field existed. The rules the executor reads say the same: name the
  condition by its place in the list, never the kind; write `ID (Name)` where the name is known, and
  a bare identifier is never a failure.
- **The archives are checked.** `tools/package.py --check` fails when a `skills/*.zip` no longer
  matches its directory, and CI runs it: the four archives had drifted ten content commits behind
  the tree, so a host installing one ran a skill that still tagged Findings and had no Response
  Actions element.

- **The investigation timebox runs from when the Case is taken, not from when the ledger is started.**
  `resolve.py` has measured the timebox from the ledger's own `started_at` since v0.2.0, but the
  procedure told the executor to record that time at step 3, after the playbook was selected and the
  evidence extracted, so the minutes those two steps took never counted. Guardrails §5 gives an
  executor *assigned a Case in Investigation* ten or twenty minutes, so the clock starts at the
  assignment: the skill now names `started_at` at its first step and the ledger step carries that time
  rather than setting one, and a test holds the order. Both skills also say what N is when the
  inventory's count is checked — the source's distinct evidence items, not its rows per alert — as the
  script's own help already did. Follow-up to ZeroSOC/zerosoc-skills#1, whose five gaps v0.2.0 closed.

- **The pin follows the framework to b36b208, and a Finding becomes an Observation.** The framework
  took its own word for the entry in a Case's record, leaving *Finding* to OCSF, where a Detection
  Finding is an Alert and an Incident Finding is a Case. The skills follow: the ledger's `findings`
  is `observations`, and so is the Note element the check reads out of the method. Every OCSF term
  stays as it was — `finding_info`, `finding_info_list` and the class names are untouched.

- **A Note renders Response Actions, and the check requires it.** The method added an element after
  the Case Timeline holding the remediation the Case carries: each Remediation Activity it references
  and each open ticket it raised, with its kind. `note_elements.py` needed no change — it reads the
  element list out of §1.6 and §2.5 — so what changed is the ledger, which now carries
  `response_actions`, and both `SKILL.md` files, which tell the executor what to put there. An
  element the script requires and the skill never mentions is an element nobody writes.

- **An Observation's side and confidence are their own attributes.** They were `zerosoc:side` and
  `zerosoc:confidence_id` in OCSF's `tags`, which OCSF intends for categorising and searching and
  whose values it does not constrain. They are now typed attributes under `finding_info.zerosoc`, so
  the source profile's `alerts[].severity` lands on `finding_info_list[].zerosoc.confidence_id`
  rather than on a tag array the Case Schema no longer declares.

- **A source's recommended actions are context, and nothing answers them.** They were carried as a
  list with a `disposition` on each, and the executor said what became of every published line —
  followed with the Observation it produced, or set aside with a reason. The reason that was wrong is
  not volume: **the source publishes two kinds of instruction in one list.** Some are checks
  ("Examine the PowerShell command line", "Inspect the parent process"); roughly a fifth of a live
  59-alert Case's 107 distinct instructions are **response actions** — "Contain and mitigate the
  breach", "Decommission compromised accounts or reset passwords", "Block IP addresses and URLs" —
  which are not triage's to perform and whose result is not evidence. Accounting for every line
  made triage answer for containment, and the only vocabulary it had for *"that is a response
  action"* was `set aside`.

  So: `dispositions()` is gone from `alert_metadata.py`, the `disposition` field is gone from each
  action, the Note check no longer reads a published procedure back to see what became of it, and
  neither decision script reports a tally. `check_run.py` reports how many the source published
  and asks nothing about them. What the executor runs is an Observation like any other, naming the
  recommendation in the Observation's `analytic` and checked as an Observation.

- **A missing technique does not cost the playbook.** The visibility gap for an absent technique
  said the candidate Incident Categories *and the playbook section* start from it. The playbook and
  its section are chosen from the **alert type**; techniques are a second route that widens the
  categories through the framework's tables. Measured on a live 59-alert Case: 14 alerts carried no
  technique, every typed alert still got its playbook section, and the Case promoted with six
  candidate categories. The sentence now names what is actually lost — the categories those tables
  would have proposed, and the confidence the technique rule would have raised.

- **How a Note spells a technique is guidance, not a conformance check.** The check reported a bare
  technique code as an advisory, because §1.6 states the `ID (Name)` rendering as a SHOULD. It goes
  with the checks #30 removed: the framework is indicative about what an executor examines, and a
  rule about how a Note spells an identifier it has already grounded in events is the same kind of
  prescription in a smaller place. Measured on a live Case: 28 observations, every one grounded, every
  Alert rendering what its detection asserted — and the only thing the check had to say was that
  `T1053` appeared once without its name. The recommendation stays in the rule files and both
  `SKILL.md`s, and `alert_metadata.py` still renders the names the framework's tables hold; nothing
  reads the Note back to check the spelling.

- **The check answers with failures and nothing else.** With the technique advisory gone nothing
  produced an advisory, so the second list was a channel with no source. `check()` and `_asserted()`
  answer with a list; the CLI prints `FAIL:` lines and no `ADVICE:` lines. #28 added the split so a
  SHOULD could be reported without refusing a Note, and the one SHOULD it carried is now guidance
  given where the Note is written.

- **The pin follows the framework to 25ac3ea.** Two releases of the method, taken together.

  A Note renders **the account before the measures**: Summary, Classification, Rationale, Observations,
  then the rest (ZeroSOC/zerosoc-framework#75). The scripts read the order out of the method, so
  the check needed no change — but both `SKILL.md` files spelled the old order out in prose, and an
  executor reading the skill would have written a Note the check then accepted. They now name the
  order the framework renders. The Case Schema also declares `ocsf_version`, so a Case written into
  another system's record says which OCSF release it was written against.

  A source's **recommended actions are indicative** (ZeroSOC/zerosoc-framework#76): one the executor
  runs is recorded as the Observation it produced, and one it does not run is recorded nowhere. `#30`
  carried that into the skills' own procedure, but `rules/checks.md` still opened with *"Answer
  every recommended action: followed … or set aside with a reason"* — the retired rule, in the text
  a host hands an executor verbatim. Measured against a live tenant: with that line in the rules and
  the opposite instruction beside it, a 59-alert Case answered 105 of its 107 distinct
  recommendations, 97 of them tagged malicious, none of them run. The line is gone.

- **The Note check answers again.** #28 made `check()` return `(failures, advisories)` and #30
  rewrote the same function; merged one after the other, `_asserted` was left returning one list
  where `check()` unpacked two, so **every** Note raised `ValueError: not enough values to unpack`
  instead of being checked. Nothing caught it because the tests that exercise the failing path go
  through the module, and the two branches each passed on their own. A test now walks every path
  through `check()` and asserts both lists come back, and the command-line tests cover the rest.

- **A recommendation is answered where it was published.** The one check that remains — an action
  the executor ran names the Observation it produced — read the actions of every alert as one list,
  keyed by the number the source gave them. A source numbers its procedure **per alert**, so "RA7"
  is one instruction on one alert and another on the next: an answer given for one alert's RA7 was
  read as an answer for every alert's, and a live 59-alert Case whose Note was complete was refused
  for two recommendations that had each been answered where they were published. The check now
  reads them per alert, and names the alert when it refuses.

- **The Note check reports advisories beside the failures, and only a failure refuses a Note.**
  `note_elements.check()` returned one flat list and every entry in it was a gate condition,
  whatever it was about. Most of them are: an Observation that cites no event, a side with no
  confidence, a recommended action nobody dispositioned, an Alert that renders nothing of what its
  detection asserted — each says the Case cannot be read as decided on evidence. Technique
  rendering is not one of them. The framework states it as a SHOULD (§1.6, §2.5), and a Note that
  cites `T1059.001` without its name is harder to read, not less true, less traceable or less
  decided. Read as a conformance condition it did real damage: a host that refuses a Note discards
  the Case's whole account of itself and runs triage again, and on a live incident the code that
  triggered it was `T1055.011_x86.exe` — a file an Atomic Red Team test drops on disk, which is not
  a citation at all. `check()` now returns `(failures, advisories)`; the CLI prints `ADVICE:` lines
  beside the `FAIL:` ones, `--json` carries both lists, and the exit status still follows the
  failures alone. A caller that wants to hold its Notes to the SHOULD can still fail its own build
  on the advisories — what it can no longer do is throw a decided Case away over a spelling.
  (ZeroSOC/zerosoc-skills#26, ZeroSOC/zerosoc-framework#73)

- **A source profile declares the determinations each verdict admits.** A source may carry a
  second axis beside its classification — what the activity *was*, not just whether it was real —
  and an executor closing a Case in the source had nothing to read to know what it may write
  there. `vocabularies.determination` names each word with the framework verdicts it may accompany;
  `only` marks a verdict that admits a single word, which is not a choice to make. For the Defender
  XDR profile a False Positive admits `notMalicious` and Insufficient Data `notEnoughDataToValidate`,
  both `only`; a True Positive and a Benign are each offered several, and whoever closes the Case
  picks the one that fits what was found. The checker holds the vocabulary to it: a verdict named
  here is a verdict of the Case Schema, and a verdict cannot both admit one word and offer a choice.
  The profile says what may be written; writing it is the host's.

- **What a source recommends is indicative, and nothing enforces it any more.** Four places held a
  run to answering every recommended action the source published: `note_elements.py` refused a Note
  carrying one without a disposition, `triage_decide.py` printed `DECISION NOT READY` and withheld
  `decision_ready`, `check_run.py` failed the run, and `alert_metadata.py` told the executor to go
  back and answer them. All four are gone, following the framework's §1.5. A source publishes its
  procedure on every alert it raises: measured on a live tenant, a 59-alert Case published 684
  recommended actions — 107 distinct instructions — and a **three-alert** Case produced a Triage
  Note of 67 observations, six of which decided it. What the executor **ran** is still held to naming
  the Observation it produced; what it did not run is neither a failure nor an entry, because a line
  recording that a recommendation was considered and found irrelevant is not evidence. The scripts
  still **report** what was run, declined and left alone — reporting is not requiring, and a reader
  of a decision can draw their own conclusion about what was left.

- **The alert-type map covers the alert titles four real incidents actually raised.** The map reads
  an alert, never the incident that holds it: measured over the alerts of whole incidents read from
  a lab tenant, 43 of 93 alerts across 13 distinct alert titles matched no rule and kept their own
  title as their type. The cost is what the type is for: one behaviour reported under two of the
  vendor's wordings counted twice instead of once (Detection & Analysis §1.1), and a ledger whose
  `alert_type` is a vendor string groups with nothing seen under another vendor's name. Choosing a
  playbook is not affected — that is done from the telemetry domain and the techniques the detection
  asserts, before this map is read. Ten of the
  thirteen now map — two of them to `Remote execution / lateral movement`, an Endpoint alert type
  the framework did not have until it was added for exactly this (ZeroSOC/zerosoc-framework#71):
  lateral movement had one home, and its telemetry was the network rather than the host. Where a
  detector id is stable it is matched first, as it should be; two detectors in these recordings
  carry more than one title, and because a detector id wins over any title match, binding them
  would have retyped alerts that were already right — those are matched by title, and a test holds
  them that way.
- **An alert a source cannot describe may now be left unmapped on purpose, with the reason.** A
  rule of `alert_types` either names the framework alert type its alerts carry, or declares
  `unmapped` and says why — the two forms are exclusive, and the schema refuses a rule that is
  both or neither. A source's correlation, attribution and containment records state a conclusion
  about a Case rather than a behaviour on an entity, and no alert type is true of them; three such
  titles are now recorded as decided rather than left looking like an oversight. The alert is
  flagged exactly as before and still deduplicates, so nothing about the run changes: what changes
  is that the maintainer's list of what to add no longer carries what was already settled.

## v0.4.1 (2026-09-21) — conforms to zerosoc-framework@b5f4966

Two defects found running the method surface of `v0.4.0` in a host that checks every Note at both
gates, which is what `note_elements.py` is for. Both are in the check and the packaging; the pin
and the method are unchanged, and nothing an implementation calls has moved.

- **A source the deployment cannot read is a visibility gap, not a Note nobody may write.**
  `note_elements.py` refused every Note of a deployment that declares no source profile: none of
  §1.1 can be read without the field names a profile carries, so each Alert rendered no assertion
  and the check called that non-conformant. The framework's answer to a source that cannot be read
  is the gap, which the run records — the check already honoured that for one assertion the source
  did not supply, and now honours it for a record it could not read at all. What a gap still does
  not excuse is an assertion the source supplied and the Note dropped.
- **The investigation skill carries the tables its own script reads.** `alert_metadata.py` ships
  in `zerosoc-investigation` and names a technique from the framework's tables; the alert catalog
  that holds those names was generated into `zerosoc-triage` alone, so at the investigation gate
  every technique came back unnamed — `T1486` included — and a Note that renders one is written
  bare, which §2.5 refuses. `02-Taxonomy/alert_types.md` is now generated into that skill too.

## v0.4.0 (2026-09-21) — conforms to zerosoc-framework@b5f4966

What one technology's records mean now has one versioned home, a deployment may override it locally,
and the method surface the framework owns — the rendering, the Case Timeline, the normative rule text —
ships here rather than in whatever runs the skills.

**Breaking, for an implementation moving from `v0.3.0`:**

- **`alert_type_map` and `--map` are gone.** The alert-type rules were absorbed whole into the source
  profile, together with `capabilities/alert_types.defender-xdr.json`. A binding that still declares
  `alert_type_map` is declaring a field nothing reads, and `tools/check_run.py` takes
  `--profile <source_profile.json>` where it took `--map`.
- **The binding names its profile as `zerosoc-defender-xdr/source_profile.json`.** Under
  `source_profiles`, keyed by the source identifier the binding already uses, and resolved against the
  tool skill installed beside the method skills — so a deployment installs the tool skill of each
  technology it runs on. What a deployment reads differently goes in a local override named under
  `source_profile_overrides`, not in fields of the binding.
- **Observations on the ledger gained `event_refs`, `first_seen` and `timeline`.** The decision rules read
  none of the three, so a `v0.3.0` ledger still decides the same way; the rest of the surface does read
  them. `timeline.py` derives T0 from the earliest Malicious `first_seen` and shows only what `timeline`
  flags, and `note_elements.py` fails an Observation that cites no event. A ledger written without them
  yields a Case with no timeline and a Note that does not pass its own check.

- **A source profile: one versioned home for what a technology's records mean.** What this project
  knew about Microsoft Defender XDR was spread over six files in three repositories, and two of them
  had already drifted — each declared what the source's remediation states mean, and one knew only
  the states that neutralize something, so a remediation the source *attempted and failed* was
  silently nothing. `capabilities/source_profile.schema.json` declares the profile and
  `tools/check_profiles.py` validates every one of them in CI. The first is
  `skills/zerosoc-defender-xdr/source_profile.json`, a **tool skill** beside the method skills: where
  each required input of §1.1 lives, what the source's words mean in the framework's and OCSF's
  terms, the alert-type rules, the capability classes it answers with their limits, the query recipes,
  the extension object it keeps on the Case — and `case_map`, every path of its records mapped to a
  Case field or ignored with a reason. That block is executable: a test walks sample documents of the source and
  fails on a key that is neither, so a field the vendor adds tomorrow is not silence. The binding names
  profiles under `source_profiles`; `alert_type_map` and `capabilities/alert_types.defender-xdr.json`
  are gone, absorbed whole.
- **A deployment may override the shipped profile locally.** After the source profile, a field the
  vendor renames is fixed by a pull request here, a pin bump and a release of whatever runs the
  skills — while the tenant stays broken, and the first hotfix outside the profile brings the
  duplication straight back. The binding now names a local override under `source_profile_overrides`
  (`capabilities/source_profile_override.schema.json`). It holds only what differs and is laid over the
  shipped profile, so the rest keeps following it across pin bumps; the profile that results is held to
  the same schema and coherence (`tools/check_profiles.py --bindings`). The shipped profile stays the
  default. A local alert-type rule is tried before the shipped ones, which stay as they are, so a title
  the shipped rules do not know is one small rule. A reader that takes the profile's JSON itself, and not through the loader, is given
  the profile as the deployment reads it (`scripts/source_profile.py --effective`). A run read through
  an override says so: `scripts/source_profile.py` prints the record for
  the ledger and the source's entry for the Case's `provenance.products`, whose profile version carries
  the override's digest, and `tools/check_run.py` fails a ledger that does not carry it and a Note whose
  Provenance does not name it. An override
  names the shipped version it was written against and is flagged stale — never refused — once the
  shipped profile moves past it.
- **The tool skill's other half: the expertise.** `skills/zerosoc-defender-xdr/SKILL.md` says which of
  the framework's questions this source answers and what each answer is worth — that an absent
  capability and an empty answer are indistinguishable in its data, so the binding is what tells them
  apart; that its own verdict may be a human's or the product's and is weighed by nobody; that a
  remediation state says what was done to one entity and never that the Case is explained; and the
  traps that cost real runs, from a merge that moves an incident to one process listed twice because
  two alerts described it differently. It cites the profile and restates none of it.
- **The method surface moves here: rendering, the timeline and the rule text.** A rule the framework
  changes should be a skills release and a pin bump; three of them needed a patch somewhere else as
  well, because something else owned them. All three scripts read **the ledger** the decision rules
  already run on, so nothing is copied into a second shape: an observation now also says the events it
  rests on (`event_refs`), when the thing it reports happened (`first_seen`) and whether the
  narrative shows it (`timeline`).
  `select_playbook.py` returns the playbook's **candidate Incident Categories** in the playbook's
  own order — for the alert type that fired, since a whole playbook has no "first" one and gives
  them per alert type — reading the element whole where it wraps or lists.
  `timeline.py` builds the **Case Timeline** and **derives T0**, the earliest Malicious
  `first_seen`: context may come before it, a Malicious entry may not. It flags the one entry that
  carries T0, reads ISO 8601 and epoch milliseconds alike, and fails a T0 no entry carries, a stated
  T0 the observations contradict, and an observation placed by when it was made instead of when it happened.
  `note_elements.py` prints the elements of a conformant Note **as the framework names them**, with
  all it says each contains, and checks an assembled one: a side without a confidence, context with
  one, an observation that cites no event, a technique code written bare anywhere in the Note — and
  `T1114.003 (Name)` is not one — an Alert that renders nothing of what its detection asserted, a
  recommendation followed that names no Observation, a gap that names no check. An element the framework
  renames or adds is required under its new name **with no change to the script**, and one it cannot
  read stops it. It renders the structure and runs the checks — the prose stays the executor's,
  because a Note written by a template would be a form and the framework asks for an account.
  And the **normative rule text** ships as skill content (`rules/*.md` in the triage and
  investigation skills), in the framework's words and naming nothing the skills do not define, so a
  human reading the skill and a model reading a prompt are held to one wording. `check_skills.py`
  holds the rule files to what it holds a `SKILL.md` to.

The framework pin moves 37 commits, from before the Case Schema was mapped natively to OCSF, and
now sits on `main` at the merge of framework PR #66. The three skills were instructing an agent to
produce Notes whose elements the framework no longer defines, and to hand on two fields the Case
Schema now rejects.

- **What a Note summarizes, the Case keeps.** The framework's evidence rule changed with the pin: a
  Observation's evidence is kept with the Case and cited by identifier, not cited alone, because a
  citation is evidence only while the source still holds the event. The Note still summarizes and
  still pastes no raw log; the instruction now says which of the two is which.

- **What the detection asserts is read before enrichment.** The skills read the Alerts for their entities
  and their type and dropped everything the detection said about the threat. The new
  `scripts/alert_metadata.py` extracts the six required inputs of Detection & Analysis §1.1 — the
  technique identifiers, the threat name and family, the detection source and detector, the per-entity
  remediation state, the source's description and its recommended actions — under the field names the
  deployment's map declares under `detection_metadata`, and records them in the ledger. The techniques
  resolve against the framework's own tables into candidate Incident Categories, a sub-technique falling
  back to its parent (`select_playbook.py --technique`), and they now count in the confidence leaving
  triage, which rises on alerts of different **techniques** and not only of different types. Each
  recommended action is followed or set aside with a stated reason: `triage_decide.py` refuses to call
  the decision ready while one is unread, and `check_run.py` fails a run that leaves one. An entity the
  source already blocked, quarantined or removed is recorded and never weighed — it is an action of the
  Case, not an explanation of it — and the questions it leaves open are named. An assertion the source
  does not supply is a visibility gap with the check it prevented, so a deployment carrying none of them
  still runs and degrades on the record.

- **Both Notes render the Case, in one element structure.** Classification first, and it carries the
  decision: Close or Promote at triage, the verdict at investigation, beside severity, confidence, impact
  and the category. Then Summary, Observations, Rationale, Case Timeline, Visibility Gaps, Provenance. The
  Investigation Note gains a Summary. `zerosoc-triage` and `zerosoc-investigation` write to this
  structure and no longer point at the deliverable templates, which are being rebuilt.

- **Three elements dissolved.** *Actions Taken* — the check that produced an Observation is that Observation's
  `analytic`, rendered beside it. *Executed Queries* — a query that produced an Observation is the same
  `analytic`. *References* and *Evidence References* — the events are cited with each Observation, and the
  preserved-evidence pointer moved to Provenance.

- **`t0` and `timeline` are gone from the contracts.** T0 is the Case's `start_time`, which every Case
  carries: it opens at the earliest Alert and moves earlier whenever a Malicious Observation cites an earlier
  event. The Case Timeline is the Observations flagged `zerosoc:timeline`, rendered in `first_seen_time`
  order, not a field. `resolve.py` says so where it named the timeline as T0's source.

- **Response actions are entries on the Case.** `zerosoc-response` records each action as its own
  `finding_info_list` entry typed `action`, carrying the Remediation Activity event — against the Case,
  not against the Observation that prompted it, because the reasoning may be retracted and the action still
  happened. The skill now reads the entries on arrival, so a tool-initiated action that fired before any
  executor opened the Case is not done twice. `autonomy.py` follows.

- **Course of Action is the executor's.** The framework defines it that way, and the adversary's sequence
  is the course of the attack.

## v0.3.0 (2026-09-18) — conforms to zerosoc-framework@5f4ab24

The release the live acceptance run was made on, on two tenants (alert evidence only, and full process
telemetry).

- **A visibility gap no longer caps the Case's confidence.** The rule was removed from the framework, so
  `triage_decide.py` and `resolve.py` no longer lower the level when the ledger records a gap: confidence
  follows the observations that were gathered, and the gap is recorded in the Note and counted by the
  Visibility-Gap Rate. The playbook selector and both procedures say the same. `check_run.py` still holds a
  run to recording the gaps its binding implies.

- **Acceptance harness for a live run.** `tools/check_run.py` recomputes what a run reported from the
  artifacts it produced: the evidence inventory against the evidence, the alert observations against the
  deployment map and the framework catalog, the timebox against the ledger's timestamps, the verdict
  against the rule, the sweep against the Note, and the binding against every data source the playbooks
  name. It also holds the run to the visibility-gap rule: every required source the binding marks
  unavailable must be a recorded gap (Playbook Architecture §7). It lists the source titles the map does not cover, to be reported back.
  Tested against faithful and unfaithful runs.

- **Harness fixes from the acceptance runs.** `check_run.py` reads the triage alerts from either ledger
  shape, sees every playbook a run selected, and no longer counts a data source that a playbook names only
  to defer it; both ledgers record the selected playbook (`playbook`, `playbook_version`).

- **Process lineage from the evidence.** Triage and investigation rebuild the parent/child process chain
  of a Case with `scripts/process_chain.py`, from the rows of the evidence inventory: one node per
  process (device, PID, creation time) keeping every row's verdict, parents joined on PID and creation
  time with precision-aware times, lineage gaps for parents outside the evidence, anomalies reported, and
  timeline entries with their alerts as event references for the Case Timeline. The default view is one
  chain per alert, each process under its ancestors, as an alert story is read; ancestors contributed by the
  Case's other alerts are marked as context, and `--case` joins every alert into one chain per device.
  `--telemetry` fills the gaps where the deployment has process telemetry: the ancestors no alert cited are
  reconstructed up to the retention window and marked as coming from telemetry, so a Note can tell what the
  alerts asserted from what the chain reconstructed. Without it the chain stays evidence-only and the gaps are
  recorded as gaps. Nodes carry their command lines, decodings, remediation state, hashes, paths and accounts,
  cut to length in the text view and whole in the JSON. `--width` sets where a command is cut (0: whole).
  A decoding keeps its own lines, and the number of layers a command was encoded in is named in the chain
  when the source reports it.

## v0.2.0 (2026-09-17) — conforms to zerosoc-framework@b9c29f0

Fixes found running the three skills end to end against a live Incident.

- **Evidence inventory as a step.** Triage and investigation extract the Case's evidence before the
  ledger is started and record a completeness check (`scripts/evidence_inventory.py`: de-duplicated
  entities joined to their device, extracted count against the source's count). The decision scripts
  print a note when the inventory is missing, unverified or incomplete.
- **Reference binding for a licensing-limited deployment.**
  `capabilities/zerosoc.capabilities.defender-for-business.json` answers every data source the playbooks
  name, so playbook selection reports real visibility gaps with their reason instead of `unbound`. The
  binding schema gains the optional `data_source_notes` and `alert_type_map`.
- **Deterministic alert types.** `scripts/alert_types.py` maps source alerts to framework alert types
  from a deployment map (`capabilities/alert_types.defender-xdr.json`) and collapses the same type on the
  same entity; `resolve.py` counts alert observations of one type on one entity once.
- **Measured timebox.** `resolve.py` computes the investigation timebox from `started_at` to `--now`,
  `resolved_at` or the current time, against the severity-scaled reference value, which
  `timebox_minutes` may tighten and never extend; a self-reported `timebox_expired` is a labelled
  fallback; timestamps out of order are reported.
- **Re-pinned** to the framework's head (`b9c29f0`; no change in the mirrored documents since
  `bba8527`).
- **Retrospective sweep through the case store.** Investigation binds the 90-day sweep to `cases.store`,
  never to telemetry with a shorter retention.

## v0.1.0 (2026-09-15)

Triage, investigation and response skills with the coverage rule, the resolution rule and the containment
autonomy matrix as scripts.

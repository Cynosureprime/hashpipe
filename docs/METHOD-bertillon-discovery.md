# bertillon / hashpipe / mdxfind — operating facts, indexed for retrieval

**AUDIENCE: AI agent. NOT written for a human reader.**

A human wanting to learn these tools should read `GUIDE-bertillon.md` and
`WALKTHROUGH-2011-first-crack.md`, which explain and persuade. This document
does neither. It is ordered for lookup, not for reading: literal output
strings, exact option semantics, stated costs, and the failure modes that
return exit 0. Prose that would help a human orient has been removed on
purpose.

Every fact here was verified against the tools as they run, at the build named
in §10, or carried from a recorded measurement that §10 cites. Nothing is
inferred from a type name.

---

## TRIGGERS — literal strings that should bring you to this document

As they appear ON SCREEN, across all four tools: some are rendered format
strings, and `No password hashes loaded` is john's while `Token length
exception` is hashcat's.

    0 hashes, 0 salts, 0 users loaded
    None found, sorry!
    No password hashes loaded
    no registered type verified these formats
    bertillon: field 2 is not the plaintext
    bertillon: not solved
    bertillon: SOLVED as hash:plaintext
    bertillon gate: no parsed work factor
    looks like a path but no such
    Working on hash types: MD5
    Token length exception
    hash:salt
    take no salt, and one was supplied
    cannot produce a
    unknown function
    does not apply to
    Unknown user-defined hash type
    INVALID LABEL: USER_
    unexpected character '$'
    NOTHING was loaded from this file
    userdef: loaded USER_
    not on the GPU: it takes a salt or user

---

## 0. Governing rules

**R0. A tool returning zero is not evidence of absence until it has returned
non-zero on a known positive.** Plant a canary — a known `hash:password` pair
of the type under test — as the FIRST line of every candidate file. COST of
skipping this: every entry in §7 presents as an honest negative. MAKE ONE with
mdxfind's generate mode, which hashes a password you choose under types you
name:

    echo password | mdxfind -f /dev/null -z -M e450,e451 stdin

All four parts are needed: `-M` before it, `-f /dev/null` to satisfy the
hash-file argument, and `stdin` as the wordlist. `-z` alone becomes an ordinary
MD5 run reading stdin as a hash list, which looks like a normal run. See `man
mdxfind`, EXAMPLES — the page carries the form, the flag and the caveat that
`-z` output resembles solves and is not.

**R1. Hash LENGTH DOES NOT IDENTIFY THE ALGORITHM.** mdxfind matches a short
hex hash against *any 32-char window* of the computed digest for any selected
type, by default, with no flag. All four 32-char quarters of
`SHA512("anotherpassword")` are reported as `SHA512x01`. A 32-char hex value is
therefore not necessarily MD5. CONSEQUENCE: single-mode attacks on short hashes
(hashcat `-m 5100` Half MD5) test one hypothesis out of many.

**R2. A RECORDED SAMPLE IS NOT A SPECIFICATION.** Two instances of one
failure:

- A type NAME does not state its construction. `MD5SALT` is
    `md5(md5($pass) . $salt)`. `md5($pass . $salt)` is `MD5PASSSALT` (e373).
    `md5($salt . $pass)` is `MD5USERPASS`. `hx.8` is the authority.
- A stored-form PREFIX is not a type discriminator. bcrypt's `$2a$`, `$2b$`,
    `$2x$` and `$2y$` are algorithm revisions, orthogonal to the construction.
    PHP's `password_hash()` writes `$2y$`; most current libraries write `$2b$`.

COST: a control test built on a guessed definition proves nothing, and a filter
keyed on a prefix taken from one example reports "no type can produce this
value" for the commonest form in the file.

**R3. e-numbers are POSITIONAL** and shift as built-in types are added. Key any
stored comparison on the type NAME, never on `eNNN`.

**R4. bertillon does not identify a hash.** It returns the set of types that
*could* have produced the value. For a bare 32-char hex value that set is 189
at the easy tier and no examination of the value narrows it.

---

## 1. Tool selection

| you have | you want | tool |
|---|---|---|
| unknown list, nothing solved | what forms are in it, which input channel | `bertillon -f` |
| unknown list, nothing solved | damage, salt reuse, is the split right | `bertillon -p` |
| unknown list, nothing solved | a type selection for a first cheap run | `bertillon -t e -e m` |
| `hash:password` pairs | which type(s) produce it | `bertillon --gate` |
| `TYPE hash:password` lines | does each verify under its OWN label | `hashpipe -c` |
| hashes + wordlist | search | `mdxfind` |
| plaintexts in one encoding | the bytes another encoding gives, line for line | `hashpipe -X 'emit(convert(pass, "utf8", "cp1252"), "")'` |
| solved plaintexts | structure, rules, shape | `pack2 cgrams`, `procrule -G`, `rling -q` |

`bertillon` IS `hashpipe` — the same binary reached through `argv[0]` via a
symlink, or as `hashpipe -Z ...`. Same types, same measured speeds.

**hashpipe is CPU-only by design and will not gain a GPU path.**

---

## 2. mdxfind input channels — the costliest thing to get wrong

| channel | for | selected by |
|---|---|---|
| `-f file` | plain hex digests ONLY. Vectorised fast path. | `-m` |
| `-F file` | anything not bare hex: `$id$salt$hash`, base64, `hash:salt`, `{ssha1}…` | `-m` or `-M` |
| `-J file` | as `-F`, no load-set restriction: every selected type is offered the file | `-m`/`-M` |

**`-f` DISCARDS EVERYTHING AFTER THE FIRST COLON.** A `hash:salt` line read
with `-f` loses its salt, the salted type then matches nothing, and the run
**exits 0**.

`bertillon -f` answers the channel question per distinct form, with counts:

    verdict          channel
    digest           -f
    delimited        -F      (a colon here is a field; -f would eat it)
    tagged           -F
    prefix           -F
    composite        -F
    not-hash         neither -- read the line before doing anything else

**ALWAYS READ THE LOAD RECEIPT.** Every hash file reports on stderr:

    hashes.txt: 4213 hashes, 4213 salts, 0 users loaded

`0 hashes` or `0 salts` IS the diagnosis. Before mdxfind 1.578 a file that
yielded nothing printed nothing.

**`$NT$` cannot be read by ANY channel.** mdxfind does not strip the header (it
is a John signature). Strip it, crack the bare 32-hex as NTLM, restore the
prefix before `mdsplit`.

### Option order is semantic — mdxfind acts during getopt, not after

- `-M` MUST PRECEDE `-F`, `-S`, `-U`, `-P`. Since 1.578 an `-m`/`-M`/`-h` after
a `-F`/`-J` is fatal and names the file; earlier versions ran to completion
printing a plausible `Working on hash types:` line and finding nothing.
- **Each `-M` resets the load selection.** One `-M` per group of `-S`/`-U`/`-P`.
`-M RESET` clears it.
- **Until the first `-m`/`-h`/`-M`, the selected set is MD5 ALONE.**
- **`-h` IS NOT HELP.** It is a case-insensitive PCRE over type names. Help is
`-?` or no arguments.

### Type selection width

    mdxfind -h .        22 types    (VERIFIED: a curated set, NOT everything)
    mdxfind -m e1-e999  everything

`-h .` and `-h ALL` both select that same curated 22. Anything that depends on
"we tried everything" must use `-m e1-e999`.

### The salted trap

With no `-s`, salted types consume the hash list itself as salt candidates. A
1,671-hash list once generated 903,952 salts and effectively stalled.
`bertillon -v` reports how many types in a selection want a salt the input does
not supply:

      not tried:
          251  take no salt, and one was supplied
           12  cost more than the easy tier allows

To build an unsalted-only selection by hand, filter the flag-letter column of
`hashpipe -N`: `awk 'NR>1 && $4 !~ /s/ && $4 !~ /u/'`. Measured 788 types at
the build in §10. The count is build-dependent — re-measure, do not carry it.

---

## 3. bertillon — exact semantics

    bertillon <hash>                 candidate types for one value
    bertillon <file>                 the same, for a list
    bertillon <hash>:<plaintext>     verify outright
    bertillon -f <file>              what forms are in this file
    bertillon -p <file>              what the list says collectively
    bertillon -g <file>              verify hash:plaintext pairs
    bertillon --emit-table [REF]     measure every type; compare to REF

    -t, --tier easy|medium|hard      cost budget
    -o, --only                       that tier alone, not the cheaper ones too
    -T, --truncation                 also types whose digest is longer
    -e, --emit enum|mdx|hashcat|john|cmd
    -b, --table REF.tsv              measured costs, for accurate tiering
    -v                               full breakdown

A value may be given by its first letter: `-t e -e h` is `--tier easy --emit
hashcat`.

**Selection to stdout, summary to stderr.** stdout carries nothing but the
selection, so it pipes.

**Field count decides how a value is read.** Two fields could be `hash:salt` or
`hash:plaintext` and nothing in the line says which, so BOTH are tried.

**The plaintext and the salt may be `$HEX[...]`**, decoded as hashpipe decodes
them, in the outright form and under `-g` alike; `$HEX[]` is the empty string and
a malformed wrapper is literal text. The hash field is never decoded.

**A tier is a budget, not a verdict.** Types outside the selected tier are
untested, not ruled out. The count is printed on every run.

**Operand mismatch cuts BOTH ways.** A type needing a salt is excluded when the
input supplies none; a type taking no salt is excluded when one IS supplied.
`hash:salt` on a 32-char value yields 66 types at the easy tier and 78 across
all tiers, not the 254 an unsalted reading would give.

**`--emit-table` exit codes:**

    exit 0   compared, identical (row count to stderr)
    exit 1   compared, differs -- new table to stdout, diagnosis to stderr
    exit 2   could not compare -- reference absent, unreadable, malformed

`salt_ceiling`, `salt_rel`, `field2_is_salt`, `n_acceptors` and `collides_with`
are COPIED from the reference unchanged. This binary does not measure them;
`tools/bertillon-probe` does, and that run takes about 35 minutes.

**The reference path is always explicit.** No default location, no search path.
Userdef types are excluded unless `--include-userdef`, and then their measured
columns are blank.

### `-e hashcat` and `-e john` cannot express every type

hashcat and John name far fewer constructions than mdxfind. The count they drop
is reported. `-e hashcat` prints ONE MODE PER LINE because hashcat's `-m` takes
one mode per run where mdxfind's takes a set.

**The mode count is not the type count.** 25 modes came from 19 of 66 types; a
type can map to several modes. 47 of those 66 had no hashcat mode at all. COST
of reading the mode count as coverage: 47 constructions silently untried.

---

## 4. hashpipe — verification, not search

Input `[TYPE[xNN] ]hash[:salt]:password`. Verified lines to stdout, unresolved
to stderr. **The two streams are the result.**

| option | fact |
|---|---|
| `-c` | verify each line against its OWN leading TYPE label only. No detection, no fallback. ~240:1 faster than identification on an iterated salted type. |
| `-m spec` | strict FILTER, not a hint. Append `auto` whenever the type is uncertain, or an omitted type under-reports silently. |
| `-L N` | max estimated seconds per verify, **default 1000**. A SKIPPED verify is reported exactly like a FAILED one — line to stderr, no distinguishing diagnostic. No real hash type exceeds the default, so by default no hash is excluded; lower it (e.g. 0.1) to skip long-running hashes. |
| `-s file` | **DUAL USE, no diagnostic**: statistics filename in a normal run, the hx salt value in `-X`/`-F` expression mode. Not both. |
| `-T` / `-G` | self-tests over every registered type. Run FIRST after any build. |
| `-N` | type table as TSV: index, name, hashcat modes, flag letters, self-test vector. |
| `-X expr` | evaluate an hx expression for each input line. The hash functions are those mdxfind and mdindex have; a hash type's name is not one, so write `md5(sha1(pass))`, not `md5sha1(pass)`. Standalone `hx` has only the core built-ins, so a catalog expression using another (`lm()`) fails there with `unknown function`. |

**`-X` is a list converter.** `emit(x, "")` writes the value alone: no tab,
no label, `$HEX[]` when it is not printable. One line comes out for each line
in, and a conversion that cannot be carried out writes an EMPTY line, never a
marker, so `paste` keeps a converted list aligned with its hashes:

    hashpipe -X 'emit(convert(pass, "utf8", "cp1252"), "")' < plains > plains.1252
    paste -d: hashes plains.1252 | hashpipe

To find which code pages give the bytes, loop over a group and compare:

    hashpipe -X 'for cs in charsets("windows") { emit(md5(convert(pass, "utf8", cs, "fail")), cs) }'

The names `convert()` and `charsets()` accept are in Appendix C of `hx.8`.

`bertillon --gate` wraps this: it computes `-L` from each line's own parsed
work factor BEFORE starting, because hashpipe reports a cost-skipped type and
an unhandled format with the same message.

---

## 5. Reading bertillon output — literal strings

| string | meaning | next action |
|---|---|---|
| `SOLVED as hash:plaintext -- N type(s) verified` | the line was `hash:plaintext` and N types reproduce it | if N>1, see §6 |
| `field 2 is not the plaintext -- N types tried, none matched` | two fields, and field 2 is a SALT not a password | read as `hash:salt`; the candidate set follows |
| `not solved -- N type(s) tried, none matched` | nothing verified | §7 row "gate line comes back bare" |
| `hash:salt` followed by e-numbers | the selection, for `mdxfind -M` | keys are POSITIONAL (R3) |
| `N types to try (…, easy tier)` | the APPLICABLE set | `widen:` line states what raising the tier adds |
| `no wider tier available` | no higher rung adds anything for this form | not an error |
| `M not tried` | partitioned in the `-v` breakdown | the four figures sum to M |
| `cannot produce a N-character <set> form` | arithmetic exclusion | says NOTHING about any algorithm |
| `take no salt, and one was supplied` | operand mismatch | these types apply to a DIFFERENT input |
| `cost more than the easy tier allows` | deferred, NOT decided | `--tier medium` to include |
| `looks like a path but no such` | a mistyped filename was about to be parsed as a hash | fix the path |
| `N e-number(s) shifted position; not a change` | built-ins were added since the reference | expected; compare on NAME |
| `derived digest lengths (bytes): [8, 16, 20, 24, 28, 32, 40, 48, 64]` | the length partition in use | 8/24/40 are REAL (TIGER at 24, RMD320 at 40) |

---

## 6. Several types verifying is the NORMAL case

SHA1, AICH and SHA1UTF7 all verify the same pair. AICH over one small block IS
SHA-1. `hashpipe` reports only the first match because a cracker needs one
answer; bertillon reports every one.

**NTLM / NTLMH / MD4UTF16 are ONE algorithm (MD4) over UTF-16LE**, and
the types differ only in the conversion:

| type | conversions offered |
|---|---|
| `NTLM`, `MD4UTF16` | UTF-8 -> UTF-16LE only; ill-formed UTF-8 gives no hash. One computation under two names |
| `NTLMH` | that, PLUS a UTF-16LE zero-extend of each byte (hashcat's shortcut, not NTLM) |

**NTLM is what Windows computes:** the text is converted properly, from UTF-8 or
from a code page, to UTF-16LE, and MD4 is taken over that. hashcat mode 1000 is
NTLM, and `hashpipe -N` lists it there. hashcat's implementation of it
zero-extends each byte instead, which agrees with Windows only on ASCII; the
shortcut has been copied widely. It is detected and verified, but it is NOT
NTLM, hence the separate name NTLMH. A non-ASCII pair that verifies only as
NTLMH was made by such an implementation, not by Windows.

A code-page password, as Windows hashes it, is NTLM over the code page's
UTF-16LE reading: convert the plaintexts to UTF-8 first (§4), then verify.

**INFERENCE AVAILABLE — from WHICH labels verify.** On ASCII the two
conversions coincide and all three verify. On non-ASCII input:

| labels that verify | the plaintext bytes were |
|---|---|
| all three | valid UTF-8, decoded as UTF-8 |
| NTLMH alone | zero-extended: each byte read as one character, by a hashcat-style implementation |

So all three agreeing does NOT mean the plaintext is ASCII.

Which label to record is a judgement about where the list came from. Nothing in
the line decides it.

---

## 7. Traps, indexed by symptom

| symptom | real cause | check |
|---|---|---|
| mdxfind finds nothing, exit 0, salted types selected | `-f` used on `hash:salt`; salt discarded at the first colon | the load receipt: `0 salts` |
| `Working on hash types: MD5` and nothing else | no `-m`/`-h`/`-M` reached before the file | reorder: selection BEFORE `-F`/`-J` |
| run completes, `None found, sorry!`, too few lines processed | one over-long line ended the dictionary read | `LC_ALL=C awk 'length($0)>0 && length($0)<=256'` |
| whole file matches nothing, presents as a wrong wordlist | CRLF list against LF candidates | `bertillon -p` reports it; `file list.txt` |
| a type "is not registered" under a lowered `-L` | it was SKIPPED FOR COST — same message | drop the `-L`; at the default a skip means a wrong bench_rates.h rate, a defect to report |
| gate line comes back bare | four indistinguishable causes, in this order: password wrong; fields in wrong order; plaintext recorded in a different ENCODING from the one hashed; construction not registered | for the encoding, convert the plaintexts with `hashpipe -X` (§4) and gate again; for the last, write it in `hx` + a `userdef.txt` stanza (§9). A wider search will NOT find either. |
| a verified line, but candidates derived from it yield nothing | **salt folded into the password field.** Verifies perfectly, so verification cannot catch it. Every recorded plaintext carries the salt. | `bertillon -p`. It reports a run only where EVERY record shares it, so it sees a CONSTANT salt and is blind to one that VARIES — two hex characters over 256 values share no run. Silence there is not a negative. |
| `bertillon` answers `NOTHING to try` for a value `hashpipe` identifies | **version skew.** `bertillon` and `hashpipe` are ONE binary reached two ways. They cannot disagree unless they are different builds. | run both on the same line; `command -v hashpipe bertillon`; compare md5 |
| `$NT$`-prefixed hashes match nothing under any channel | mdxfind does not strip the John signature | strip, crack bare, restore before `mdsplit` |
| salted run stalls, enormous salt count | no `-s`: the hash list became the salt candidate list | 1,671 hashes -> 903,952 salts |
| 32-char hex assumed MD5, MD5 sweep finds nothing | R1: it may be a 32-char window of SHA1/SHA256/SHA512/NTLM | broad `-m` set, not one mode |
| `--emit-table` says "identical" while listing ADDED rows | userdef types were in the comparison domain | they are excluded by default; do not re-add them |
| two hosts produce overlapping work | corpora not partitioned before launch | `rling` subtract beforehand: 155,285 of 425,228 candidates were duplicated once |
| a monitor stays silent and you assume health | the watch fired only when ALL boxes went idle | alert on ANY unit idling |

---

## 8. What none of these tools do

**They do not rank by likelihood, and bertillon will not.** Measurements:
77 of the 78 salted 32-character types accept every salt length tried, so salt
length does not narrow the answer; the only labelled corpus available is one
file per type; and a corpus labelled by what solved it measures the SEARCH, not
the population. Counterexample on record: a list published across three modes,
every record verifying under its claimed one, all three a single algorithm
misfiled.

**They do not read the filename, the challenge text, or the organiser's
intent** — and those beat them routinely. An expensive KDF is evidence the
passphrase is meant to be DERIVED rather than searched. An 11-character token
in a filename is a video ID.

**They do not profile plaintexts.** Once anything cracks, the yield is in
reading what came back: `pack2 cgrams` for segmentation, `procrule -G` for the
rules, `rling -q` for shape.

**bertillon output is type identification, NOT a cracked-password record.**
Found-lines come from `hashpipe` and `mdxfind`, which own that format.

---

## 9. Defining a new type: an hx expression in a `userdef.txt` stanza

A construction no built-in computes becomes a type in both mdxfind and hashpipe
with no C code and no rebuild: write it as an hx expression, test it with
`hashpipe -X`, and register it in `userdef.txt`. FIRST confirm no built-in
already does it: gate a known pair (§3). If the expression equals a built-in,
the loader prints a dedup advisory naming the `eN`; use that, it has a tuned
GPU path.

Worked example throughout: **`sha1("hedgehog" . salt . pass)`**, the salt an
email address, the hash list `hash:email`.

### Step 1. Write the expression and prove it against an independent computation

    $ hashpipe -X 'sha1("hedgehog" . salt . pass)' -p password123 -s alice@example.com
    9183deab30346c910f5d0b1cad532d0f91b78d44
    $ python3 -c 'import hashlib;print(hashlib.sha1(b"hedgehog"+b"alice@example.com"+b"password123").hexdigest())'
    9183deab30346c910f5d0b1cad532d0f91b78d44

The second computation must not be hx. Agreement with hx alone proves only that
hx agrees with itself.

- **Slots:** `pass`, `salt` (`-s`) and `user` (`-u`) are accepted in a user type.
  `salt2` and `pepper` are REJECTED at load. For a two-salt format, carry the
  second operand in `user`.
- **Literals** are double-quoted. `.` concatenates. `sha1()` returns lowercase hex;
  `sha1_bin()` returns raw bytes. Function names: `hx.1`.
- **No `$` sigil.** `$salt`, as hashcat writes it, prints
  `hx:1: unexpected character '$'` to stderr and then a digest to stdout. A
  pipeline that discards stderr sees a normal result. Read stderr.

### Step 2. Write the stanza

`userdef.txt` lives in the DIRECTORY COMPONENT of `$MDXFIND_CACHE`. That is
the ONLY place either tool looks. With `MDXFIND_CACHE` unset, no user type loads.

    # sha1 of a fixed prefix, the email address as salt, then the password
    [HEDGEHOG]
    id = hedgehog
    hx = sha1("hedgehog" . salt . pass)

| key | effect |
|---|---|
| `[HEDGEHOG]` | output label `USER_HEDGEHOG`. The `USER_` prefix is part of the label |
| `id` | selector `-m u<id>`: here `-m uhedgehog`. An exact string, never a regex; free-form |
| `hx` | read verbatim to end of line, never tokenised by the stanza reader |
| `#`, blank | ignored. An unknown key is warned about and ignored |

### Step 3. Validate the load in BOTH tools

    $ mdxfind -Y        (and: hashpipe -Y)
    userdef: loaded USER_HEDGEHOG (-m uhedgehog, op 1088, 40-char digest, uses salt): sha1("hedgehog" . salt . pass)
    userdef: USER_HEDGEHOG (-m uhedgehog): suggested stable shared id = 56f3b40b7bb25f80.
    userdef: 1 user-defined hash type(s) loaded from <dir>/userdef.txt

- **`uses salt` MUST appear** for a salted expression. If it is missing, the
  expression does not say what was meant.
- **`op` differs between the two tools** (1088 against 1100) and shifts as
  built-ins are added. Never key on it (R3). Key on the `id`.
- **Suggested stable id:** a hash of the compiled expression. A `USER_*` found
  file is interpretable only with its `userdef.txt`, so a content-derived `id`
  is self-describing.

### Step 4. Canary (R0)

    $ echo alice@example.com > salts.txt
    $ echo password123 | mdxfind -m uhedgehog -s salts.txt -f /dev/null -z stdin
    USER_HEDGEHOGx01 9183deab30346c910f5d0b1cad532d0f91b78d44:alice@example.com:password123

This must equal Step 1. Plant that line in the hash list.

### Step 5. Search

    $ mdxfind -m uhedgehog -F hashes.txt words.txt
    hashes.txt: 3 hashes, 3 salts, 0 users loaded
    -m uhedgehog: not on the GPU: it takes a salt or user, which user types do not have on the GPU yet; running on CPU.
    USER_HEDGEHOGx01 9183deab30346c910f5d0b1cad532d0f91b78d44:alice@example.com:password123

- **`-F`, not `-f`.** `-f` gives `0 hashes, 0 salts` and
  `NOTHING was loaded from this file` (§2).
- **GPU:** salted and user-slot types run on the CPU, and say so on the line
  shown. For any user type, that status line is the authority on where it runs.
- **Depth:** `-i 2` also tests x02, which is the expression applied again to
  the HEX of the x01 result, with the SAME salt. Labelled `USER_HEDGEHOGx02`.
  An expression using `emit()` is compared at x01 only.

### Step 6. Verify

    $ hashpipe -c < found.txt                     # each line under its own label
    $ sed 's/^[^ ]* //' found.txt | hashpipe      # unlabelled: auto-detection includes user types
    $ sed 's/^[^ ]* //' found.txt | hashpipe -m uhedgehog

hashpipe emits the same `USER_HEDGEHOGx01` label as mdxfind, so `mdsplit` files
both tools' output into one ledger.

### Email-salt specifics

| fact | consequence |
|---|---|
| The salt is hashed as the bytes given. `Alice@Example.com` gives a different digest from `alice@example.com` | if the site lowercased before hashing, either lowercase the salts or define a SECOND stanza (its own `id`) with `lower(salt)`. Verified: `sha1("hedgehog" . lower(salt) . pass)` on `Alice@Example.com` reproduces the lowercase digest |
| `.` and `+` in a local part are ordinary salt bytes | `bob.smith+news@example.org` loads and solves unaltered |
| A quoted local part may contain `:` | in the hash file the salt MUST be `$HEX[...]`, or the colon splits it and the type finds nothing, exit 0. mdxfind then finds it, but WRITES THE SALT BACK UNWRAPPED, colon and all |
| hashpipe does not decode a `$HEX[]` salt for a USER type, and does not re-split a colon-bearing one | such a line goes to stderr under `-c`, auto and `-m u<id>` alike, though it is correct. Built-in salted types (e.g. SHA1SALTPASS) read back both forms. A DEFECT, open at the build in §10. Until fixed, check those lines one at a time with `hashpipe -X ... -s '<salt>'` |

### Traps, by symptom

| symptom | cause | check |
|---|---|---|
| `Unknown user-defined hash type uX (not found in $MDXFIND_CACHE/userdef.txt)`, exit 1 | `MDXFIND_CACHE` unset in that environment, `userdef.txt` in the wrong directory, or the `id` mistyped | `mdxfind -Y` |
| `INVALID LABEL: USER_...` from `hashpipe -c`, exit 2 | hashpipe was run without `MDXFIND_CACHE`, so it knows no user types | `hashpipe -Y` |
| unlabelled `USER_` pairs come back unresolved with no diagnostic | the same, without `-c` | `hashpipe -Y` |
| the load line lacks `uses salt` | the expression does not reference `salt` | re-read the `hx =` line |
| `stanza [X] (near line N): hx expression failed to compile` then `refusing to run.` | ONE bad stanza stops BOTH tools for EVERY type, including runs that select only a good one. Every error is listed in one pass | test each expression with `hashpipe -X` BEFORE adding it; fix or comment out the bad stanza |

**Older documentation is out of date.** Three places still say user types are
unsalted and password-only, or that hashpipe validates them with an empty salt:
the User-Defined Types part of `hx.1`, the troff mdxfind manual's "v1 Scope",
and the USER-DEFINED TYPES section of `man hashpipe`. The troff manual also
says a bad stanza is skipped while the others still load; at the build in §10
it stops the run. This section was verified at that build: `salt` loads,
solves and verifies. `user` is accepted by the loader but was not exercised.

**Not covered here:** the optional `form =` key, which declares a stored form
where one field holds salt and digest together (e.g. `form = salt(8) . digest(32)`).
It changes the label to one without `xNN`. It was not exercised for this
section.

---

## 10. References

Read the MAN PAGES, not `-h`/usage output. Usage text was incomplete for years
(mdxfind documented 30 of 40 options, hashpipe 14 of 25); the man pages are the
authority. Installed under `/usr/local/share/man/man1`, so `man` and `apropos`
work.

    man bertillon        man hashpipe        man mdxfind
    man procrule         man rling           man 7 rules32
    hx.8                 authority on what each type computes

| for | read |
|---|---|
| cost-vs-yield of every technique | `contest/history/TIME-ALLOCATION.md` (not-yet-published) |
| cheap moves that beat compute | `contest/history/CHALLENGE-HEURISTICS.md` (not-yet-published) |
| every trap in §7, with its full case history | `contest/history/TOOLING-TRAPS.md` (not-yet-published) |
| the verify-instead-of-crack model | `contest/history/PAIRED-VERIFICATION.md` (not-yet-published) |
| what to do after the first hit | `contest/history/CORRELATION-DISCOVERY.md` (not-yet-published) |
| encoding forensics, `$HEX[]`, per-corpus splits | `contest/history/WORD-PATTERNS.md` (not-yet-published) |
| the example-file construction (`e31`, `saltfull.txt`) | `docs/BENCHMARK.md` in the mdxfind distribution |
| this tool's design decisions and their basis | `SPEC-hash-shape-filter.md` (not-yet-published) |
| a human-readable introduction | `GUIDE-bertillon.md`, `WALKTHROUGH-2011-first-crack.md` |

Counts in this document were measured on `mdxfind` 1.581 and `hashpipe` 1.204.
The `-X` recipes in §4, all of §6 and the encoding and `$HEX[]` rows of §7 were
verified on `hashpipe` 1.249. §9 was verified on `mdxfind` 1.704 and
`hashpipe` 1.251, 2026-12-07.

Type counts and selection sizes are build-dependent: re-measure them, do not
carry them forward. The version string names the `hashpipe.c` revision only, so
two builds that differ in behaviour can report the same number. Establish what
a binary does by running it, not by reading its version.

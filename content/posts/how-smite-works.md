---
title: "How smite works"
description: "A technical overview of smite, our fuzzer for Lightning nodes."
date: 2026-12-23
authors: [matt]
tags: [smite, fuzzing]
---

[smite](https://github.com/lnfuzz/smite) is a coverage-guided snapshot fuzzer for LND, Core Lightning (CLN), LDK, and Eclair.
It acts as a malicious peer, sending fuzzer-generated messages to a Lightning node and checking the node's behavior against the BOLT specifications.
As of today, smite has found [42 bugs](/projects/smite/) across the four implementations.

I [introduced smite](https://morehouse.dev/lightning/fuzzing-lightning-with-smite/) on my personal blog in September.
This post goes into more detail about how it works, including our ongoing work on commitment fuzzing and LLM analysis of fuzzing campaigns.

## Background

I first pitched the idea for smite in 2023.
I wanted to build something like [syzkaller](https://github.com/google/syzkaller), a kernel fuzzer that combines system calls in unexpected ways, except that it would combine Lightning protocol messages instead.
But it was a daunting project, and I expected it to take many months (or even a year) before producing any results.
So instead I focused on code audits and on writing fuzz tests for individual implementations, which uncovered [several vulnerabilities](https://morehouse.dev/lightning/).

Over time it became clear that this approach wasn't scaling.
There were far more vulnerabilities than I could find on my own, especially when focusing on one implementation at a time.
And fuzz tests written for one implementation often needed to be completely rewritten for the others.
I eventually published [an article](https://spiralxyz.substack.com/p/nerd-of-the-month-5-a-castle-of-glass-1f4) encouraging the Lightning ecosystem to take security more seriously, since I couldn't find and fix everything myself.

By late 2025, smite was starting to look more feasible.
I had been mentoring [Erick Cestari](https://github.com/erickcestari) and [Nishant Bansal](https://github.com/NishantBansal2003), who were interested in Lightning security work and wanted to help with the project.
Around the same time, [Niklas G&ouml;gge](https://github.com/dergoegge) told me that [fuzzamoto](https://github.com/oss-garage/fuzzamoto), his snapshot fuzzer for Bitcoin full nodes, was finding real bugs in Bitcoin Core and other node software.
Niklas wrote a prototype that adapted fuzzamoto to fuzz LND, and I started building the rest of smite on top of it.
Erick and Nishant joined the project in early 2026.
Since then, [ek](https://github.com/ekzyis), [Devansh Vashisht](https://github.com/devvaansh), [Chandra Pratap](https://github.com/Chand-ra), and [Ashish Kumar Dash](https://github.com/Ashish-Kumar-Dash) have also made significant contributions.

## Architecture

smite runs a Lightning node inside a [Nyx](https://nyx-fuzz.com/) VM, along with bitcoind and a smite *scenario*, which is the program that acts as the node's peer.
We call the Lightning node being fuzzed the *target*.
[AFL++](https://github.com/AFLplusplus/AFLplusplus) runs on the host, where it generates inputs for the scenario and uses coverage feedback from the target to decide which inputs are worth keeping.

At the beginning of a fuzzing campaign, the scenario starts bitcoind and the target, funds the target's wallet, and completes the BOLT 8 handshake and `init` exchange (unless we're fuzzing those).
Then Nyx takes a snapshot of the entire VM.
The snapshot is restored before every test case, so fuzzing time is spent on the messages being tested instead of on starting nodes and replaying handshakes.

At the end of each test case, the scenario sends a `ping` to the target.
If the target doesn't respond with a `pong` in time, smite reports a hang.
The scenario also checks that the target is still running and reports a crash if it isn't.

Here is what this looks like for smite's `ir` scenario, which is described [below](#ir-programs):

![Diagram of smite's architecture. On the host, AFL++ and the IR mutator produce programs. Inside a Nyx VM, the smite scenario runs each program against the target node and bitcoind. Coverage and crashes flow back to AFL++.](/images/how-smite-works.png)

## Target-specific hacks

The four implementations are written in four different languages, and getting them all to work well with AFL++ and Nyx required some interesting hacks.

### Coverage

AFL++ expects the target to write coverage information to a shared memory region.
How we accomplish that depends on the target:

- **LND:** Go's compiler supports coverage counters, but it puts them in a dedicated section of the binary instead of in shared memory.
  So we [map AFL++'s shared memory](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/workloads/lnd/sancov.go) on top of that section, and LND ends up writing coverage directly to AFL++.
- **CLN:** CLN runs about 30 processes that would all write to the same locations in shared memory, making the coverage information unreliable.
  To prevent this, we [relink each binary](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/workloads/cln/build-cln-lto.sh) with a different offset so that it gets its own region of shared memory.
- **Eclair:** Eclair runs on the JVM, so we wrote a [Java agent](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/workloads/eclair/eclair-sancov/src/main/java/EclairSanCov.java) that adds coverage instrumentation to the bytecode as classes are loaded.
- **LDK:** LDK is a library, so we wrote a [simple wrapper](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/workloads/ldk/src/main.rs) around ldk-node and compile it with cargo-afl.
  Normally cargo-afl also enables LDK's fuzzing mode, which weakens some of the cryptography.
  We disable that mode since we want to fuzz the same code that runs in production.

### Crash detection

When a node crashes, its sockets get closed before the process has completely exited.
If smite checks on the process during that brief window, it looks like the node is still running and the crash gets missed.
To avoid this race, we use `LD_PRELOAD` to load a [crash handler](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/smite-nyx-sys/src/nyx-crash-handler.c) into the target, which reports the crash to Nyx before the sockets are closed.
Eclair has [its own version](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/smite-nyx-sys/src/jvm-crash-handler.c) of the crash handler for the JVM.

LND also required a [small patch](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/workloads/lnd/Dockerfile#L48-L55), since its gossip code recovers from panics that would otherwise crash the node.

### Performance

Some default behaviors of the targets make fuzzing very slow.
For example, CLN only polls for new blocks every 30 seconds, and Eclair waits 2 seconds before processing a new block.
We patch both of them to process blocks much faster.

Eclair also has a problem with the JVM's C2 compiler, which optimizes frequently executed code in the background.
This is normally a good thing, but any optimized code is lost when the snapshot is restored, so C2 ends up repeating the same work for every test case.
We disable C2 to avoid the problem.

## IR programs

smite's simplest scenario sends the fuzzer's raw bytes to the target as a single Lightning message, which works well for finding message parsing bugs.
To reach deeper protocol states we have the `ir` scenario, where each input is a small program written in an intermediate representation (IR).
This is another idea we got from fuzzamoto.

An IR program is a list of instructions, where each instruction can use the results of previous instructions as inputs.
For example, here is part of a program that opens a channel with the target (some inputs are omitted for readability):

```
v63 = BuildOpenChannel(v35, v51, v52, v53, v54, v57, v56, v57, v13, ...)
v64 = SendOpenChannel(v63)
v65 = RecvAcceptChannel(v64)
v66 = ExtractFundingPubkey(v65)
v67 = CreateFundingTransaction(v40, v66, v52, v13)
v68 = SendFundingCreated(v67, v39, v41, v51)
v69 = RecvFundingSigned(v68)
BroadcastTransaction(v67)
MineBlocks(8)
```

Note that `v65` is the `accept_channel` message received from the target, and the funding pubkey from that message is needed to create the funding transaction.
Many Lightning messages depend on previous messages from the target like this, so smite can't build all of its messages ahead of time.
Instead, smite interprets the program one instruction at a time while connected to the target.
This is different from fuzzamoto, which [compiles](https://github.com/oss-garage/fuzzamoto/blob/4191a90026eb2a2aa14174e83bf23e9ca28c6ce1/fuzzamoto-ir/src/compiler.rs) the entire program to a list of simple actions before running it.

AFL++'s normal mutations would just corrupt these programs, so we replace them with a custom mutator that understands the IR.
It creates new programs using [generators](https://github.com/lnfuzz/smite/tree/0a0e507ca0948936076377df9c669f10f72da75a/smite-ir/src/generators), which know how to do things like open a channel, and [mutators](https://github.com/lnfuzz/smite/tree/0a0e507ca0948936076377df9c669f10f72da75a/smite-ir/src/mutators), which make random changes to existing programs.
For example, a mutator might reorder two instructions, or it might change one of an instruction's inputs to a different variable of the same type.

### Affine types

Mutations can cause a performance problem if we're not careful.
Suppose a mutator deletes `SendOpenChannel` from the program above but leaves `RecvAcceptChannel` in place.
The target won't send `accept_channel` since it never received an `open_channel`, so smite would sit there waiting for the message until it times out.
The timeout is 1 second, which is several times longer than most test cases take to run.
If this happened often, we would spend most of our fuzzing time waiting on timeouts.

To prevent this, `SendOpenChannel` outputs a special variable (`v64` in the program above) that gives the program permission to receive one `accept_channel`.
`RecvAcceptChannel` requires that variable as an input, and the variable can't be used again afterwards.
So a program can never have more `RecvAcceptChannel` instructions than `SendOpenChannel` instructions, no matter how it gets mutated.
`SendFundingCreated` and `RecvFundingSigned` work the same way.

In programming language theory, types with this at-most-once property are called [affine types](https://en.wikipedia.org/wiki/Substructural_type_system).
Chandra [added them](https://github.com/lnfuzz/smite/pull/97) to smite.

## Oracles

Crashes and hangs are easy to detect, but most of the bugs smite finds don't cause either one.
More than half of the bugs found so far are spec violations, such as accepting a channel that BOLT 2 says must be rejected.

To detect these bugs, smite has [oracles](https://github.com/lnfuzz/smite/tree/0a0e507ca0948936076377df9c669f10f72da75a/smite/src/oracles) that check the messages sent by the target.
For example, when smite receives an `accept_channel`, the oracle checks whether BOLT 2 required the target to reject smite's `open_channel` instead.
It also checks that the fields in the `accept_channel` are valid.
Nishant and ek have added similar oracles for `funding_signed`, `channel_ready`, and `shutdown`.

Once smite finds a spec violation, it tends to find the same one repeatedly until the target is fixed.
To reduce the noise, each target has a list of known violations that smite ignores.

## Commitment fuzzing

So far most of our fuzzing has focused on opening and announcing channels.
We're now working on fuzzing what happens after that, when HTLCs are added and the commitment transactions get updated.
When smite adds an HTLC to a channel, the messages normally look like this:

```
smite                          target
  |                              |
  |------ update_add_htlc ------>|
  |----- commitment_signed ----->|
  |<------ revoke_and_ack -------|
  |<---- commitment_signed ------|
  |------ revoke_and_ack ------->|
```

Affine types aren't a great fit here.
They work well for handshakes like `open_channel` and `accept_channel`, where one message from smite gets one message in response.
But the number of messages smite gets in response to `commitment_signed` isn't fixed.
In the sequence above the target sends two messages, but if it had no updates to make to smite's commitment transaction, it would only send `revoke_and_ack`.
And if there are several HTLCs for the target to fail, it might fail them all at once or do it over multiple commitment updates.
We can't predict which one will happen when the program is generated.

### Implicit receives

So for commitment updates, we [decided](https://github.com/lnfuzz/smite/issues/111) that IR programs should only contain instructions for the messages that smite sends.
The *executor*, which is the part of smite that runs IR programs, [keeps track of the channel state](https://github.com/lnfuzz/smite/blob/0a0e507ca0948936076377df9c669f10f72da75a/smite/src/channel_state.rs) and automatically receives messages from the target when needed.
This means the sequence above only takes three instructions:

| Instruction | What the executor does |
| --- | --- |
| `SendUpdateAddHtlc` | Sends `update_add_htlc` |
| `SendCommitmentSigned` | Sends `commitment_signed` |
| `SendRevokeAndAck` | Receives `revoke_and_ack` and `commitment_signed`, then sends `revoke_and_ack` |

There are only two situations where the executor waits for messages from the target before sending:

1. **Sending `commitment_signed` when smite doesn't have the target's next per-commitment point.**
   smite usually needs this point to sign the target's next commitment transaction, and the target sends it in `channel_ready` or `revoke_and_ack`.
   If the target owes smite one of those messages, the executor waits for it.
   Otherwise there's no way to create a valid signature, and the program ends early.
2. **Sending `revoke_and_ack` when the target owes smite a `commitment_signed`.**
   smite could send `revoke_and_ack` without waiting, since it doesn't contain anything that depends on the target's `commitment_signed`.
   But the messages normally happen in this order, and waiting allows programs to complete the commitment update and continue on to deeper protocol states.

In all other cases, the executor sends the message immediately.
For example, if a program does `SendRevokeAndAck` on a channel that has no HTLCs or pending updates, the target doesn't owe smite anything, so the executor sends the unexpected `revoke_and_ack` and we find out how the target handles it.
This means mutators can add, remove, or reorder commitment instructions however they want without causing unnecessary timeouts.

There is one exception to the first situation.
In the target's commitment transaction, the per-commitment point is only used in HTLC outputs and in the output for the target's own balance.
If the target has no balance and there are no HTLCs (e.g., right after smite opens a channel without pushing any funds), neither of those outputs exists, so smite can sign the transaction without knowing the point.
In that case the executor doesn't wait, which allows us to test how the target handles several `commitment_signed` messages in a row.

### Current status

Nishant has been implementing most of this.
The instructions for `update_add_htlc`, `update_fee`, and `commitment_signed` have been merged, and `revoke_and_ack` is [in review](https://github.com/lnfuzz/smite/pull/361).
We still need to write generators that use the new instructions before we can start running fuzzing campaigns with HTLCs.
However, Niklas already found one HTLC bug in September, using a private branch of smite with early experimental support for HTLCs.
If a peer sent CLN an `update_add_htlc` with an extremely large amount followed by `commitment_signed`, CLN's channeld process would [abort](https://github.com/ElementsProject/lightning/issues/9576).

## LLM analysis

Oracles can only detect the types of bugs that we've written checks for.
Sometimes smite triggers a bug that the oracles miss, and the only evidence is in the target's logs or databases.
To find these bugs, we've started using LLMs to analyze the artifacts from our fuzzing campaigns.
The process works like this:

1. Minimize the corpus of inputs that AFL++ saved during the campaign.
2. Replay each input with debug logging enabled, saving the logs, databases, and coverage.
3. Generate summaries of the logs and databases.
4. Have an LLM look for evidence of bugs, focusing on one message type at a time.
5. Confirm each bug, usually with a failing test.

The summaries are needed because there is far too much data for an LLM to read directly.
For example, our [`logtemplates`](https://github.com/lnfuzz/smite/tree/0a0e507ca0948936076377df9c669f10f72da75a/scripts/analysis/cmd/logtemplates) tool summarizes logs by replacing the numbers and hex strings in each line with placeholders and then combining the duplicates.
For each unique message, the summary contains the number of times it was logged and an example input that triggered it.
We intentionally don't try to flag suspicious messages in the summaries, since our heuristics would be biased towards the types of bugs we already know about.

So far we've only done this for LND, using a campaign from November that had 574 inputs after minimization.
Replaying those inputs generated over a million lines of LND logs, which `logtemplates` reduced to 697 unique messages.

### Example: LND #11608

The program shown earlier is from the November LND campaign, and it triggered a bug that the oracles missed.
These are the relevant instructions:

```
v55 = LoadAmount(10830882791)
v57 = LoadAmount(0)
v63 = BuildOpenChannel(v35, v51, v52, v53, v54, v57, v56, v57, v13, ...)
```

The sixth input to `BuildOpenChannel` is `max_htlc_value_in_flight_msat`, and the eighth is `htlc_minimum_msat`.
The program originally used `v55` for the sixth input, but a mutator changed it to `v57`, so both parameters ended up as 0.
With a `max_htlc_value_in_flight_msat` of 0, LND wasn't allowed to send any HTLCs on the channel at all.

LND could have rejected the channel for this, but BOLT 2 doesn't require it to, so the oracle didn't report anything when LND accepted.
The channel opened successfully, and smite didn't detect any problems.

However, the LLM noticed the following error in LND's logs, which only occurred once across all 574 replays (shortened for readability):

```
[ERR] FNDG: Unable to advance state(...): failed adding to graph:
      error sending channel update: ... invalid max htlc for channel update
      ... HtlcMinimumMsat: (lnwire.MilliSatoshi) 1000 mSAT,
      ... HtlcMaximumMsat: (lnwire.MilliSatoshi) 0 mSAT,
```

The error happened when LND created its `channel_update` for the new channel.
LND used smite's `max_htlc_value_in_flight_msat` as the maximum HTLC size, but it didn't let the minimum go below its own default of 1000 msat.
Since the minimum was larger than the maximum, LND rejected its own `channel_update` as invalid.
As a result, LND got stuck partway through setting up the channel and never announced it to the network.

We [reported the bug](https://github.com/lightningnetwork/lnd/issues/11608) along with a failing test, and it was fixed four days later.

### Results

We found 11 of the bugs on our [bug list](/bugs/) this way.
smite triggered five of them, but the oracles didn't detect them:

- [LND #11598](https://github.com/lightningnetwork/lnd/issues/11598): `channel_announcement` accepted with unsorted node IDs
- [LND #11608](https://github.com/lightningnetwork/lnd/issues/11608): channel stuck because of an invalid `channel_update` (the example above)
- [LND #11616](https://github.com/lightningnetwork/lnd/issues/11616): incomplete cleanup of failed channels
- [LND #11618](https://github.com/lightningnetwork/lnd/issues/11618): banned Unicode characters accepted in text fields
- [LND #11676](https://github.com/lightningnetwork/lnd/issues/11676): misleading log messages when channel funding fails

smite didn't trigger the other six, but the LLM discovered them while investigating the code and artifacts:

- [LND #11626](https://github.com/lightningnetwork/lnd/issues/11626): `announcement_signatures` lost when using a non-default configuration
- [LND #11628](https://github.com/lightningnetwork/lnd/issues/11628): gossip cache limited by message count instead of memory
- [LND #11669](https://github.com/lightningnetwork/lnd/issues/11669): high-S signatures accepted
- [LND #11672](https://github.com/lightningnetwork/lnd/issues/11672): RBF cooperative close fails for some channels
- [LND #11674](https://github.com/lightningnetwork/lnd/issues/11674): empty `shutdown` script accepted
- [LND #11675](https://github.com/lightningnetwork/lnd/issues/11675): pending channel limit can be exceeded

These bugs also show us where smite can be improved.
For example, #11672 and #11674 are both in LND's cooperative close code, which our campaigns don't reach yet.

The logs and databases turned out to be the most useful artifacts.
In theory, an LLM could find all of these bugs just by reading LND's source code.
As a small experiment, we tried to find #11608 that way, giving the LLM only the source code and having it focus on `channel_ready` and `channel_update` (the two messages involved in the bug).
We ran it once for each message, and it missed the bug both times.
Coverage reports were less useful, though they did help the LLM find code that smite wasn't reaching.

## Future work

Besides finishing commitment fuzzing, these are the main things we'd like smite to do next:

- Connect to the target from [multiple peers](https://github.com/lnfuzz/smite/issues/356), which is needed to fuzz HTLC forwarding.
- Have the [target open channels](https://github.com/lnfuzz/smite/issues/357) to smite.
  Currently smite is always the one opening the channel.
- [Disconnect and reconnect](https://github.com/lnfuzz/smite/pull/283) during a test case.
- Fuzz cooperative closes.
  The oracle for `shutdown` has been merged, but the [generator](https://github.com/lnfuzz/smite/pull/372) is still in progress.
- Fuzz [dual funding](https://github.com/lnfuzz/smite/pull/239) and [taproot channels](https://github.com/lnfuzz/smite/pull/210).
- Trigger [chain reorgs](https://github.com/lnfuzz/smite/pull/219) during a test case.
- [Restart the target](https://github.com/lnfuzz/smite/issues/358) when replaying inputs after a campaign, since some bugs only show up after a restart.
- Support the deterministic [Bedrock](https://github.com/lnfuzz/smite/pull/366) hypervisor as an alternative to Nyx.

Most of these are already in progress.
Devansh is working on having the target open channels, Nishant on reconnecting and reorgs, ek on cooperative closes, and Erick on dual funding, taproot channels, and Bedrock support.
There are more ideas in our [issue tracker](https://github.com/lnfuzz/smite/issues).

We're also cleaning up our LLM analysis tools and merging them into the smite repo so that we can use them on the other three implementations.
Eventually we'd like to write automated checks for some of the bugs that the LLM has found.

To follow our progress, check out the [smite repo](https://github.com/lnfuzz/smite) or subscribe to our [feed](/feed.xml).

# MockKit runtime-reachability confirmation for KVA-1001 sign-off

**Context:** Draft message to Tapani (or whichever Loop engineering lead signs off) to close the `[engineering to confirm at KVA sign-off]` bracket in the KVA-1001 companion note under Vulnerability Record 1 → Risk Controls → Residual Risk / Acceptance.

**Reference artifacts (all in `sbom_gen/loop_output_build8811_binary/`):**
- `tidepool-loop-binary-sbom.spdx.json` — 47 packages in Build 8811 .ipa
- `BUILD-INFO.txt` — confirms this is Build 8811, version 2.0.0, bundle id `org.tidepool.Loop`, app_build=8811

Both were produced by `sbom_gen/ipa_sbom.py` walking Info.plist files in the signed .ipa.

---

## Draft Slack message

Hey Tapani — one last confirmation needed to close the KVA-1001 for Build 8811.

The binary SBOM (from `ipa_sbom.py` against the actual signed Build 8811 .ipa) shows these four frameworks are compiled into the shipped bundle:

- `MockKit.framework`
- `MockKitUI.framework`
- `LoopTestingKit.framework`
- `MockInsulinDeliveryPumpPlugin.loopplugin`

For the KVA I've asserted: *"no runtime code path in the Tidepool Loop production execution graph exercises them under normal insulin-delivery use"* — and marked it `[engineering to confirm at KVA sign-off]`. Before I finalize the KVA, can you confirm:

1. **Runtime reachability:** are any of MockKit / MockKitUI / LoopTestingKit / MockInsulinDeliveryPumpPlugin actually invoked at runtime in a production Tidepool Loop build? (i.e., is there any code path from `Loop.app` startup or normal insulin-delivery flow that instantiates one of their types or dlopen's one of their bundles?)
2. **Why they're bundled:** if the answer to (1) is "no", do we know why they're being linked/bundled anyway — is it a scheme misconfiguration, a compile-time hook keeping them, or a shared-with-testing dependency we should trace?
3. **Planned action:** OK to note in the KVA that exclusion of Mock* / Testing* targets from the Tidepool release scheme + CircleCI archive configuration is on the engineering backlog for a subsequent build?

If (1) is a "yes" for any of them, I'll need to elevate this from a companion note to a real Vulnerability Record and rework the risk assessment — so a definitive answer matters.

Happy to hop on a 10-minute call if it's faster than typing.

Thanks,
Ben

---

## Where his answer lands in the KVA

Current text (KVA-1001 filled.docx, Vulnerability Record 1 → Risk Controls → Residual Risk / Acceptance, last companion note):

> *Companion build-composition observation (Build 8811 binary SBOM diff): MockKit, MockKitUI, LoopTestingKit, and MockInsulinDeliveryPumpPlugin are present as compiled frameworks in the Build 8811 .ipa. These are test-support frameworks; no runtime code path in the Tidepool Loop production execution graph exercises them under normal insulin-delivery use **[engineering to confirm at KVA sign-off]**. No tracked NVD CVE applies at their pinned versions. Planned action (companion, tracked in the post-market surveillance plan and Tidepool engineering backlog): exclude Mock and Testing targets from the Tidepool release scheme and CircleCI archive configuration in a subsequent build; re-verify absence in the next binary SBOM.*

**If Tapani confirms (1)=no:** strike the `[engineering to confirm at KVA sign-off]` bracket and, if he provides the underlying reason (2), append it. Example:

> *…do not exercise them under normal insulin-delivery use (verified by [Loop engineering lead], YYYY-MM-DD, via [static/runtime analysis / dead-code review / scheme audit]). No tracked NVD CVE applies…*

**If (1) = yes for any of them:** do not sign the current KVA. Move that framework's presence into a new Vulnerability Record with a proper risk assessment. Ping me and we redo Section 3.

**On (3) — planned action:** if he confirms, no text change needed. If he says the exclusion is *not* planned (e.g., the Mock targets are load-bearing for some production feature), rewrite the "Planned action" sentence accordingly.

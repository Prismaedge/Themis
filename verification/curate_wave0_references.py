from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUGS_PATH = ROOT / "bug-ledger.json"
REFERENCES_PATH = ROOT / "reference-inventory.json"

NON_DEFECT = {
    "2c9a69d12f971f165b47fa2421f02a8be8379ec0": "Design-only bug-to-invariant history; no runtime defect fix is present.",
    "5cdebc10ae44649a900324be2d32ba9adcd7b457": "Verification inventory tooling, not a product defect fix.",
    "7b7fdafb045436fd357ac95d414966bfe2e3aa99": "Verification assurance tooling, not a product defect fix.",
    "915c7ae72377f1977f262156b8a2866b659a20b9": "Merge of verification assurance tooling, not a product defect fix.",
}
SEPARATE_TEST_MAP = {
    "013fb429751c2bc2973a2d1911684401471284ea": "BUG-0026",
}
REVIEWED_NON_DEFECT = {
    "0003f146ed4d5cc9afcb4d21cd25716c6895aae1", "0bd00b0e4a59b7cf2d63440bdc12e1bff99060e5",
    "0f41e6d0a12c7b11394e304d227f2c752ac77ff7", "1c01def1441f3f76918b5bf3e3cd8312bef04d13",
    "1db956f45c6dcba29a8d565fac09d0666a4a30a5", "1e8b91e8f6bf3a4cea8d240e0e7e0aa68c1600ba",
    "329cc1eeb2c4acd9e4aaa3f5d379e8fda9d01287", "32f4860edeb753b40c6db7fcae2272b11a28ebf1",
    "3add0139cf32da2b9ce81505108c24520f97c492", "3f1108572099840d443166531866cee14f2e70fa",
    "40fecba8b59a0c67783b8a2695e4e5633a3d8162", "4be8cd991214a9328c21267e4af2abe8e02e3b13",
    "4c776aaeff6a7c76fb3e122975b0825175517ac2", "66c8424f2789ed747958ddddd198fc5099361ffd",
    "7069f4f3dee374056f24657a81e140fb3692a245", "78175886ca889175a9d5a58a1c4d95f0ed0372b5",
    "7e5a8c2cae1355a4f63debbe66471637f8e13a3f", "8fb378a163f3d3002451ab3043356c3d9f240a16",
    "a46c53a1da402b48e9a3f65720ef729172f49f49", "ae2f07d7cc7aee801e331d4796cb6197f9e0c5d1",
    "b481826f0eb32867878944a412b79388101f1b2d", "bcc10c850e0f2aa8f61e2f38b87c09c27b3bc72d",
    "c36ae475680bfd7259c51662c824bf05dc741052", "c54963c4876a2afa4c86de350cff0208805a116a",
    "c87467f00e10e0d34f2bda7f2b7e15e78364579a", "ca24e083680ebb50e4f57b1c21d20e4fc6851a48",
    "ca392bcd55d44b3388ce37637f17460f1b3daedc", "ce54679dfe8d4152fb1fffc9ebbc21588354ea3f",
    "dec658bc0c25cf29b57cce214b21b7a14cf56443", "ded0d509a3e620e6f9fb4f4630a6c466441bd594",
    "e0dd7f9d068897758b6d39424bbcec5346936ce7", "e85c83fdc840b5ebba0944b73cdb6819f98a4a51",
    "e8c2f69039cf9ed10efbe89aab5a97f46b6fd153", "e945babe2715fcbf7101b0b225b0ea252720c2ce",
    "f17204b30cc3860412df6957657f73e4c92fee39", "f93d0b14a53071a7757c32c671027e1504430523",
    "faa79e5da0a56aad7ba27c48f7950dd9bfc532c3", "055be92f314af35e4e033d8163c6f99ca07fc4a7",
    "144a1eec87d22f29d7479fd62a35fd919c1eb3b4", "1c01db2a73e2887c685cd0f3fa649c73e1f799e3",
    "1c257d0509b4f0a4cb29044e27962af4a043b99e", "2320a2e6d8056e31f2c06ae148797dc5bcb0b681",
    "24eed24b03acf2b8a196b2ad025a019ea67273e6", "322ff09bc731ec3084708e09aa278f1c5af16c0f",
    "3387aa64d7b9f555c620f40ceef48c5490e43dfb", "33be4db2480e2f957d786b6adc1ab524e574b88a",
    "343708c27c605d403e6c024bb84da33c2e225829", "390f0a3220001e8fba868e13937946d0887f9587",
    "4843b11e010ee18fed9b0dfefb7b9943b6eff848", "49817d17215a27a155e8b3d0c17e2a520de4ebea",
    "561fdb179ae04788e9c4d4902ef3b9ca61a598cd", "5fabb48d6a62c396dc3766dd63eae5c59ebcb8be",
    "6187ea146ed2eafbf9678def7cee11f430843fe1", "67eef938d3270c9a00dc8ac9a2760e0194c42de2",
    "6fb1f94a0d009edcd59d8a156b2bc164178acd9f", "73fd788c95bf2643a466d37f8979cda484585c98",
    "78984710a843ca8fdc3045ff4b43d89bef045c89", "7ac34edb6c0217757375eac3334447bb35f289af",
    "7d487b3f49b20ba84aa7be6780d9065cd920f102", "7f6ea03adb5d66c7600e224697da8d9b13554236",
    "87a1ff24fdf658ffa8cae02a4f8d4db4139fad25", "945db64c4df18b901bf7b70ac9a01498deee5d2a",
    "953575223d08633e6a6214824e6348363b84a7e8", "9564bf5b53c15c2b4953c9612a5d0f3ed5ba2571",
    "9966873cf930c9f9b7798a129ced714988d1df98", "9a1687406daa85457238640de3e6c9a53d255195",
    "9a17e170c76de74228de8fc75fe6a02807622bcb", "a00351ab5fb7e7d1e5605ac41f266fce3bf28371",
    "a7904d1f3d4243e8928181d276ea9b76a60d3e86", "b2d7b7cd9ba8c1e514bb8e52a7e4de2a4a6e0c15",
    "b44b847e8417e9489fc99abfb891e0ab71756980", "baead02530bf934b9c03ca0656c623cca43aadc6",
    "da2da6f3a44ff0e019d616a919b8c11ba049fb52", "dd46baa61b05b6176069b6b46682b503fbce1f82",
    "de782c454f6b7df0d01eb3a4654d5636e00ccdb1", "e6ec9ad13ff5db270187b4d235f8475d1291a2f6",
    "e9caaf17f8a00be67b62416a80cd155bcf63c2ce", "eaecb9d8b66e904b22dbba7c64e899de681f0e50",
    "f5917b3ae83d1694940898c4ea2dc3a8a55ad77e", "f64006981f15b95b79064c62ee113b7fd78680ee",
    "f971d9736761b184b9d20f0daf20f5d3c124a6a6", "facdbb6f5dd187cf332f774de39afb92be6b06f2",
}

VERIFICATION_NON_DEFECT = {
    "055be92f314af35e4e033d8163c6f99ca07fc4a7", "2320a2e6d8056e31f2c06ae148797dc5bcb0b681",
    "390f0a3220001e8fba868e13937946d0887f9587", "3add0139cf32da2b9ce81505108c24520f97c492",
    "7ac34edb6c0217757375eac3334447bb35f289af", "ae2f07d7cc7aee801e331d4796cb6197f9e0c5d1",
    "c54963c4876a2afa4c86de350cff0208805a116a", "c36ae475680bfd7259c51662c824bf05dc741052",
}


def reviewed_reason(commit: str, subject: str) -> str:
    if commit in VERIFICATION_NON_DEFECT:
        return "Reviewed verification, test-stability, or evaluation-harness change; no product defect fix."
    if subject.lower().startswith("docs:"):
        return "Reviewed documentation-only change; no runtime defect fix."
    if "release" in subject.lower():
        return "Reviewed release packaging/integration change; originating defect fixes are mapped separately."
    return "Reviewed feature implementation or merged feature integration; not a historical defect fix."


def bug(number, fix, subsystem, files, symptom, cause, reason, *, merges=(), seeds=()):
    return {
        "bug_id": f"BUG-{number:04d}", "fix_commits": [fix], "merge_commits": list(merges),
        "duplicate_of": "", "subsystem": subsystem, "source_files": files,
        "symptom": symptom, "root_cause": cause, "invariant_ids": [], "seed_tests": list(seeds),
        "status": "deferred", "deferred_reason": reason, "counterexample_artifacts": [],
    }


NEW_BUGS = [
    bug(34, "810d3682af9f07b0ca06fc655ff766219d4dc706", "browser",
        ["browser-extension/src/navigation.js", "browser-extension/test/navigation.test.mjs"],
        "Redirect navigation could lose the original destination before policy evaluation.",
        "Only redirect notification context was captured; a missing redirect notification left no pre-request destination record.",
        "Wave 1 browser model-based navigation-context verification is required.",
        merges=["4afd1dc058ab8fdc754526ac4f16e0b70a5f9068"],
        seeds=["pre-request context recovers the destination when the redirect notification is missing"]),
    bug(35, "2ca3dbf0af5a6e3bda55a0eb3210b51da8dc5760", "browser",
        ["browser-extension/src/navigation-state.js", "browser-extension/src/navigation.js", "browser-extension/test/navigation.test.mjs"],
        "Session Allow rules could survive without bounded matching exception state.",
        "Worker reconstruction trusted owned DNR rules without validating persisted tab/URL/expiry state, and exception persistence was not bounded or atomic.",
        "Wave 1 browser navigation authorization and recovery verification is required.",
        seeds=["worker reconstruction removes expired and unmanaged session Allow rules"]),
    bug(36, "78b9628bd9bda3f4fd0f964a9358d82474b2d547", "management",
        ["management/src/App.tsx", "management/tests/event-availability-ui.test.mjs"],
        "Event evidence could show a stale temporary rule name after an Access Control rename.",
        "The drawer omitted current channel policies and suppressed the resolver's secondary current-rule provenance.",
        "Wave 1 Management availability and current-rule projection verification is required.",
        seeds=["endpoint evidence drawer uses the shared availability resolver and endpoint inventory"]),
]

NEW_BUGS.extend([
    bug(37, "632cf73bbed8a651f31a8e6238e230e0594c7e12", "other",
        ["agent/atlas/mediation.go", "agent/atlas/mediation_test.go"],
        "Duplicate capture surfaces and unclassified destinations caused redundant analysis and AI-provider overhead.",
        "Mediation lacked bounded request/direction/content deduplication and invoked analyzers for unclassified traffic.",
        "Pipelock/mediation deduplication and analyzer-budget verification require a separate subsystem plan.",
        seeds=["TestMediationObserverDeduplicatesCaptureSurfaces", "TestMediationObserverSkipsAnalyzerForUnclassifiedTraffic"]),
    bug(38, "65807ccd85773d2c3d8b80ad4acea10d94bd5284", "installer",
        ["browser-extension/scripts/Install-ThemisManagedBrowser.ps1", "installer/tests/crx-extraction.test.ps1"],
        "Managed Browser Sensor CRX extraction could fail under Windows PowerShell 5.1.",
        "Extraction depended on constructor/API behavior that was not compatible with PowerShell 5.1 rather than using a portable stream and ZipArchive sequence.",
        "Installer/Windows lifecycle verification is a separate subsystem program.",
        seeds=["PowerShell 5.1 CRX extraction"]),
    bug(39, "f6740472449ee8f7a220f59262fe30449d975990", "sic",
        ["management/server/index.mjs", "management/server/navigation_canary.test.mjs"],
        "Legacy bearer authorization could take precedence over an explicitly supplied SIC identity.",
        "Endpoint authorization selected legacy/admin mode before checking for SIC headers during optional legacy migration.",
        "SIC/signing verification is a separate subsystem program.",
        merges=["05567b96f6128e8ae967330417c4f43ac014699b"],
        seeds=["SIC identity takes precedence over legacy bearer during canary signing"]),
    bug(40, "eb7c818764831c45324e37a9f08e6d40bd98e41b", "management",
        ["management/package.json", "management/package-lock.json", ".github/workflows/ci.yml"],
        "Management dependencies carried published advisories and CI used an outdated Node runtime.",
        "Dependency ranges and lock state retained vulnerable packages while CI still selected Node 22 instead of the required Node 26 runtime.",
        "Wave 1 Management dependency and lockfile integrity verification is required.",
        merges=["68b027e8859d38fc1ddc063680b19b548b3e7d99"]),
    bug(41, "f4761be75b5ff02cb79c8d6bd79b2ff0e33f0710", "installer",
        ["scripts/install-windows.ps1", "installer/tests/sic-installation.test.ps1"],
        "Endpoint installation could not use an internal Management CA before the first HTTPS request.",
        "PowerShell used Windows trust without provisioning the supplied public CA before gateway download and SIC enrollment.",
        "Installer/Windows lifecycle verification is a separate subsystem program.",
        seeds=["Internal CA installation trust and ordering checks passed"]),
])


def main() -> int:
    bug_document = json.loads(BUGS_PATH.read_text(encoding="utf-8"))
    reference_document = json.loads(REFERENCES_PATH.read_text(encoding="utf-8"))
    bugs = bug_document["bugs"]
    by_id = {item["bug_id"]: item for item in bugs}
    for item in NEW_BUGS:
        existing = by_id.get(item["bug_id"])
        if existing is None:
            bugs.append(item)
            by_id[item["bug_id"]] = item
        elif existing != item:
            raise ValueError(f"ambiguous existing entry: {item['bug_id']}")

    shared = by_id["BUG-0011"]
    for commit in ["a50d4bb592ce65a7af2392f5e675a4a13d34bde2"]:
        if commit not in shared["fix_commits"]:
            shared["fix_commits"].append(commit)
    for file in ["browser-extension/scripts/Test-ThemisManagedInstall.ps1", "installer/tests/managed-browser-policy.test.ps1"]:
        if file not in shared["source_files"]:
            shared["source_files"].append(file)
    continuation = by_id["BUG-0026"]
    for seed in ["redirect context and one-time Allow authorization survive controller restart", "incomplete native responses follow signed failure mode and fail open with an authorized continuation"]:
        if seed not in continuation["seed_tests"]:
            continuation["seed_tests"].append(seed)
    semantic = by_id["BUG-0032"]
    if "9ed079670fa5aab2ccbbcf79fceeff0ced60e0ec" not in semantic["merge_commits"]:
        semantic["merge_commits"].append("9ed079670fa5aab2ccbbcf79fceeff0ced60e0ec")

    fix_map = {}
    merge_map = {}
    for item in bugs:
        bug_id = item["bug_id"]
        if item.get("duplicate_of"):
            for commit in item["fix_commits"]:
                if commit in merge_map and merge_map[commit] != item["duplicate_of"]:
                    raise ValueError(f"ambiguous duplicate commit: {commit}")
                merge_map[commit] = item["duplicate_of"]
            continue
        for commit in item["fix_commits"]:
            if commit in fix_map and fix_map[commit] != bug_id:
                raise ValueError(f"ambiguous fix commit: {commit}")
            fix_map[commit] = bug_id
        for commit in item.get("merge_commits", []):
            if commit in merge_map and merge_map[commit] != bug_id:
                raise ValueError(f"ambiguous merge commit: {commit}")
            merge_map[commit] = bug_id

    def assign(reference, classification, bug_id, reason):
        current = (reference["classification"], reference["canonical_bug_id"], reference["reason"])
        expected = (classification, bug_id, reason)
        if reference["classification"] != "unreviewed" and current != expected:
            raise ValueError(f"refusing to overwrite reviewed reference: {reference['reference_id']}")
        reference["classification"] = classification
        reference["canonical_bug_id"] = bug_id
        reference["reason"] = reason

    for reference in reference_document["references"]:
        commit = reference["commits"][0]
        kind = reference["kind"]
        if commit in NON_DEFECT:
            assign(reference, "non_defect", "", NON_DEFECT[commit])
        elif commit in REVIEWED_NON_DEFECT:
            assign(reference, "non_defect", "", reviewed_reason(commit, reference["subject"]))
        elif kind == "regression_test" and commit in SEPARATE_TEST_MAP:
            canonical = SEPARATE_TEST_MAP[commit]
            assign(reference, "originating_fix", canonical, f"Separate regression-test commit reproducing and constraining {canonical}.")
        elif commit in merge_map:
            canonical = merge_map[commit]
            assign(reference, "duplicate", canonical, f"Merge/duplicate reference for {canonical}; originating fix is already recorded.")
        elif commit in fix_map:
            canonical = fix_map[commit]
            if kind == "pull_request":
                assign(reference, "duplicate", canonical, f"Merged pull request reference for {canonical}; originating fix is already recorded.")
            elif kind == "regression_test":
                assign(reference, "originating_fix", canonical, f"Regression coverage is included in the originating fix {canonical}.")
            else:
                assign(reference, "originating_fix", canonical, "")

    bugs.sort(key=lambda item: item["bug_id"])
    BUGS_PATH.write_text(json.dumps(bug_document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    REFERENCES_PATH.write_text(json.dumps(reference_document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    counts = Counter(item["classification"] for item in reference_document["references"])
    print(json.dumps({"bugs": len(bugs), "classifications": dict(sorted(counts.items()))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

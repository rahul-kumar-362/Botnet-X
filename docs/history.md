# Botnet-X release history

Start at [v0.5 on main](https://github.com/rahul-kumar-362/Botnet-X/tree/e9bb293d8106e3752eb6f25200fe26b24124bf6b). Each subsequent commit restores the source from one saved ZIP. The commit dates record this recovery. Original development dates, intermediate edits and experiments outside the archives cannot be reconstructed from the snapshots.

Choose a version to browse its source or open the diff to see exactly what changed. The test links show how each release checks its behavior.

| Version | Change | What we learned | Evidence |
| --- | --- | --- | --- |
| [v0.6.0](https://github.com/rahul-kumar-362/Botnet-X/tree/436ffe710a71d13a5c3f112612e6287f44ee3889) | Offline comparisons | The shared feature model found 403 of 410 Bot rows but made 568 Bot predictions. Review precision and recall together when choosing features. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/e9bb293d8106e3752eb6f25200fe26b24124bf6b...436ffe710a71d13a5c3f112612e6287f44ee3889) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/436ffe710a71d13a5c3f112612e6287f44ee3889/tests/test_v06.py) |
| [v0.7.0](https://github.com/rahul-kumar-362/Botnet-X/tree/e4bd0105b1ba5d313f5aeadbba18e1bc694130a1) | Guarded predictions | The guard still called 70 of 73 held-out web brute-force rows benign. Inspect each family even when the overall score looks strong. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/436ffe710a71d13a5c3f112612e6287f44ee3889...e4bd0105b1ba5d313f5aeadbba18e1bc694130a1) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/e4bd0105b1ba5d313f5aeadbba18e1bc694130a1/tests/test_v07.py) |
| [v0.8.0](https://github.com/rahul-kumar-362/Botnet-X/tree/f314b0f31271232bcd6a7335dcc84d299f7c38fc) | Review desk and transfer tests | Pooling training sources increased false alarms on CTU-13 and IoT-23. Test on an excluded source before promoting a model. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/e4bd0105b1ba5d313f5aeadbba18e1bc694130a1...f314b0f31271232bcd6a7335dcc84d299f7c38fc) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/f314b0f31271232bcd6a7335dcc84d299f7c38fc/tests/test_v08.py) |
| [v0.8.1](https://github.com/rahul-kumar-362/Botnet-X/tree/f14bdc8e32385e2e6a98815d1dc1d9151ce4a803) | Windows startup and delivery reports | A running process can deliver zero observations. Check collector exclusivity, adapter visibility and final delivery separately. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/f314b0f31271232bcd6a7335dcc84d299f7c38fc...f14bdc8e32385e2e6a98815d1dc1d9151ce4a803) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/f14bdc8e32385e2e6a98815d1dc1d9151ce4a803/tests/test_v081.py) |
| [v0.9.0](https://github.com/rahul-kumar-362/Botnet-X/tree/6b17ef0368ad41c63e8d3c8a2617eff52895c9af) | Sensor self-test and grouped retries | Repeated unanswered connections inflated the review queue. Preserve each observation while grouping related retries. An unfamiliar result alone cannot establish infection. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/f14bdc8e32385e2e6a98815d1dc1d9151ce4a803...6b17ef0368ad41c63e8d3c8a2617eff52895c9af) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/6b17ef0368ad41c63e8d3c8a2617eff52895c9af/tests/test_v09.py) |
| [v0.10.0](https://github.com/rahul-kumar-362/Botnet-X/tree/de70c954905d0bc0880f35cc0f7239a678c74769) | Hourly alerts and transaction recovery | A limited sample can hide older alerts. Query hourly alerts independently and restore detector state on write failure. See the rollback and pagination tests. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/6b17ef0368ad41c63e8d3c8a2617eff52895c9af...de70c954905d0bc0880f35cc0f7239a678c74769) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/de70c954905d0bc0880f35cc0f7239a678c74769/tests/test_v10.py) |
| [v0.11.0](https://github.com/rahul-kumar-362/Botnet-X/tree/779258e065bc8cce6c80abe5c823b43baf1f913e) | Protocol-specific evidence | UDP has no handshake. Track one-way spread separately and clear unreliable histories after a known capture gap. The offline audit flagged 43,610 of 47,859 negative-labelled TCP rows and zero of 24 positive-labelled UDP rows. These associations cannot establish live accuracy. Keep automated blocking disabled. | [Diff](https://github.com/rahul-kumar-362/Botnet-X/compare/de70c954905d0bc0880f35cc0f7239a678c74769...779258e065bc8cce6c80abe5c823b43baf1f913e) · [Tests](https://github.com/rahul-kumar-362/Botnet-X/blob/779258e065bc8cce6c80abe5c823b43baf1f913e/tests/test_v11.py) |

## Try an earlier version

From a local clone, open a separate directory for the version you want. For example, these commands leave the current checkout unchanged.

```sh
git fetch origin history/v0.6-to-v0.11
git worktree add --detach ../bx-review-09 6b17ef0368ad41c63e8d3c8a2617eff52895c9af
git diff --stat 6b17ef0368ad41c63e8d3c8a2617eff52895c9af de70c954905d0bc0880f35cc0f7239a678c74769
```

Follow the selected version's fresh installation steps in an empty environment. Use sample data. Keep the running installation, credentials, models and database separate. A code checkout cannot restore private records.

## Source and archive verification

Each ZIP was checked against its internal SHA-256 manifest. The source commits retain existing GitHub workflows and include source, notebooks, documentation, tests, example fixtures and aggregate research results. The complete ZIPs additionally include generated web assets, release manifests, optional model weights and training material. Keep those ZIPs in a separate backup. The upgrade launcher and packaged model comparisons require the corresponding archive contents.

Use PowerShell to compare an original archive with the digest below.

```powershell
Get-FileHash -Algorithm SHA256 .\Botnet-X-v0.11.0.zip
```

| Original archive | SHA-256 |
| --- | --- |
| Botnet-X-v0.6.0.zip | `9f2c477ac351a8dc7d8de5a03fe3f1643bcb5b3065e8dc39c8c01f31188f60d9` |
| Botnet-X-v0.7.0.zip | `691716b9b6ef85c66f4a2cd6a3599962742d236ec2b490611428209d43db75f2` |
| Botnet-X-v0.8.0.zip | `540dc261e55920da1b730148a44c9107fe69abf9019c48d0e9710b57982c55f2` |
| Botnet-X-v0.8.1.zip | `0a0280c2bbb3068dc12ebd437b7d359a054f163d64cd425d93b7234a65e9fe3d` |
| Botnet-X-v0.9.0.zip | `12137009dce4334d8ced4d369adb005dc30309e3e388c6f6344b8300e2c80a67` |
| Botnet-X-v0.10.0.zip | `404a903e87853a39b84ef3993f8fa24046a9c1ea9b792eb036bfd31837b89645` |
| Botnet-X-v0.11.0.zip | `05fab4f1ae25e7d2eaef6805d1291aae63c3df4907e16fe88278ca4c7331ce3e` |

## Before the next release

1. Add a test for the observed failure using synthetic or authorized anonymized fixtures. Record the failing behavior and the expected result.
2. Commit the fix and review the staged paths. Keep keys, captures, local reports, databases and training bundles private.
3. Build the dashboard before running the launcher tests. Use a disposable database for browser and PostgreSQL checks. Record skipped tests alongside the results.
4. Preserve each version's commit when merging. Store the matching installer archive and its digest separately. Test recovery in a clean directory.

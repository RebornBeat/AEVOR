# 6. Send us your results

Send a report whether things worked or not.

1. Keep the node running if you can, so the script can also ask it for its status.
2. From the repository folder:

```bash
bash tools/collect_report.sh ~/aevor-test/node.log ~/aevor-test/node.toml
```

3. It writes `aevor-test-report-<date>.tar.gz`. **Open the folder of the same name and read it before
   sending.** It holds your hardware summary, the code version, your config and your node log. User name,
   home path, host name and IP addresses are masked. Key files and passphrases are never read.
4. Attach the archive to a new issue at <https://github.com/RebornBeat/AEVOR/issues> (issues are visible to
   anyone who can see the repository), or send it privately to whoever invited you.

Include: which guide and step, what you expected, what happened, and how many validators were running.

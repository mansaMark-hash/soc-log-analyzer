# Fictional SOC investigation

This exercise uses the bundled synthetic sample. The source addresses are reserved for documentation, and the accounts and events are invented.

## 1. Run the baseline

```bash
python3 soc_analyzer.py examples/ssh-auth-synthetic.log
```

The analyzer finds 13 supported events, one ignored line, 11 failures and two accepted logins. There are two alert-worthy bursts:

- **SSH-0001 / high / 203.0.113.9:** five failed password attempts spanning two accounts. One later accepted login for an account in the repeated failure burst.
- **SSH-0002 / medium / 198.51.100.5:** five failed logins in 22 seconds, one account, no matching later accepted login.

A separate isolated failed attempt from 198.51.100.4 stays below the configured threshold, and an ordinary accepted login from 192.0.2.20 is not an alert.

## 2. Review the evidence

View the fixture with line numbers:

```bash
nl -ba examples/ssh-auth-synthetic.log
```

For SSH-0001, lines 2–6 are repeated failed attempts and line 7 is the related accepted login. For SSH-0002, lines 10–14 are the five failures. The analyzer reports evidence boundaries in chronological order; when the file is unsorted, line numbers may not be increasing or contiguous.

An analyst reviewing authorized production logs would establish whether the source was expected, ask an authorized account owner or administrator to validate the login, and review other relevant records and clocks. A high-priority signal does not automatically justify blocking an address, resetting an account or declaring compromise.

## 3. Tune the rule

```bash
python3 soc_analyzer.py examples/ssh-auth-synthetic.log --threshold 6 --window-seconds 300
```

There are no alerts with a threshold of six, because each qualifying group in the default report contains only five failures. This illustrates how raising a threshold can reduce alert volume and miss shorter bursts. Conversely, lowering thresholds can create noisy alerts.

## 4. Explain the project in an interview

- Why use a rolling window rather than grouping by calendar minute? A rolling window does not miss failures merely because they cross a minute boundary.
- Why normalize timestamps? Time zones and out-of-order records can otherwise produce misleading duration calculations.
- Why correlate later success? An accepted login shortly after clustered failures on the same account warrants additional review.
- Why not include raw user names and key fingerprints? The report needs limited evidence to guide triage, not a copy of sensitive input.
- Why use generated logs and unit tests? They make expected behavior reproducible without using real user records.

## 5. Learning exercises

Create only additional fictional logs or use logs you are authorized to review.

1. Add a failure exactly at the end of a window. Verify the inclusive boundary.
2. Add a failure just outside that window. Confirm the rule no longer matches those two events.
3. Shuffle the sample records and compare alert timestamps and counts.
4. Add an accepted login for an unrelated account. Confirm the priority remains medium.
5. Add a sample of another benign SSH log format, document expected behavior, and extend the parser with regression tests if appropriate.

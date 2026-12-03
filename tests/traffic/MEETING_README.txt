Adam and Quinn: supervised live testing
1. Adam confirms Pi database path, mirrored interface and test device MAC. Use only authorized lab devices and dummy credentials.
2. From repository root run sudo -v, then python3 Quinn_Traffic_Trials/remote_trials.py. Choose check first; adjust --db or --interface if needed.
3. Choose record, category, MAC, expected card, and 120-second capture. Adam starts the planned stimulus immediately at the Recording now cue. Timing is first database observation relative to that cue, not exact browser render or packet timestamp. Record any operator delay separately. Port scan must be under 60 seconds; missing timing is not a pass.
4. For plaintext, use a separate listener device from Kali, with dummy credentials only. Adam confirms traffic crosses monitored link.
5. Confirm stimulus ran, identify matching card and device, select card ID or miss. Save evidence, then acknowledge card in dashboard. Wait two minutes after capture before next trial; outbound volume retains its original one-hour category cooldown. If alerts merge, verify detector cooldown with Adam rather than assuming independent trials.
6. Repeat up to ten scored trials per category. Use summary for results.csv. Malicious contact is deferred until Caleb confirms feed fix. Keep captures private; do not commit them.
Validation: Python syntax checked only; live database and Pi behavior require Adam's verification. This package contains recovered recorder and updated meeting instructions, not the entire original ZIP.

# Research: The Network Health Grade

**Owner:** Brady (Rules Engine/Alert Logic) · **Code:** `analysis/health_score.py`, `dashboard/dashboard_state.py` (`grade_for`)

This document explains how SOC-In-a-Box grades a home network, compares the approach with published security scoring systems, and records the reasoning and the known limits of our choices.

## 1. Summary

The dashboard gives the home network a score from 0 to 100 and shows it as a school-style letter grade (A+ to F) in traffic-light colors. Each design choice has a precedent in a widely used security rating:

| Our choice | Precedent |
|---|---|
| Start at 100 and deduct for problems | Mozilla HTTP Observatory starts every site at 100 and subtracts penalties [1] |
| Map a 0–100 number to a letter grade | Mozilla HTTP Observatory [1], Qualys SSL Labs [2] and SecurityScorecard [3] all do this |
| School grade bands (A = 90+, B = 80–89, C = 70–79, D = 60–69, F < 60) | The same bands SecurityScorecard reports for its A–F ratings [3] |
| Severity tiers (Act now / Worth checking / Just so you know) | CVSS rates vulnerabilities as Low / Medium / High / Critical [5] |
| Red / amber / green colors with words | Traffic-light food labels, where "high, medium, low" words plus colors helped shoppers understand [6][7] |
| Few, simple, actionable alerts | NIST's research on "security fatigue" in ordinary users [8] |

The main gap: our penalty weights (25 / 10 / 3) are a reasoned starting point, not calibrated against real breach data. Section 6 covers this and other limits.

## 2. How our grade works

1. The score starts at **100**.
2. Each open problem from the **last 7 days** (one device + one kind of problem, however many times it happened) takes a **share of the points that are left**:
   - **Act now** (high severity): 25%
   - **Worth checking** (medium): 10%
   - **Just so you know** (low): 3%
3. Each kind of problem counts **at most twice** (its two worst), so one noisy detector can't sink the grade by itself.
4. Points come back when the household presses **"Got it"** or **"This is normal for this device"**, or after a quiet week.
5. The score becomes a letter: A+ 97+, A 93+, A- 90+, B+ 87+, B 83+, B- 80+, C+ 77+, C 73+, C- 70+, D 60+, F below 60.

In formula form, with each counted problem's penalty *pᵢ* as a fraction:

> score = 100 × (1 − p₁) × (1 − p₂) × …

## 3. How other security ratings work

### Mozilla HTTP Observatory (website security headers) [1]
- "All websites start with a baseline score of 100." Penalties are deducted from it, and the minimum score is 0.
- Bonus points are added only if the score after penalties is already 90 (A) or more, so extra credit can't hide a real problem.
- Letter grades: 100+ A+, 90–99 A, 85–89 A-, 80–84 B+, 70–79 B, 65–69 B-, 60–64 C+, 50–59 C, 45–49 C-, 40–44 D+, 30–39 D, 25–29 D-, 0–24 F.
- **Takeaway for us:** the closest match to our model. It shows that "start at 100, subtract for problems, show a letter" is an accepted way to present security to non-specialists.

### Qualys SSL Labs (HTTPS server configuration) [2]
- A numeric score "between 0 and 100" from weighted categories (protocol support 30%, key exchange 30%, cipher strength 40%).
- Grades: 80+ A, 65+ B, 50+ C, 35+ D, 20+ E, below 20 F.
- Some single problems are severe enough to **cap** the grade or set the score to zero, whatever else is right (for example, "A zero in any category will push the overall score to zero"). Certificate problems such as an expired or self-signed certificate "immediately result in a zero score".
- **Takeaway for us:** serious problems should pull the grade down hard on their own. Our 25% "Act now" penalty does this: one serious problem alone drops an A+ to a C.

### SecurityScorecard (company cyber-risk ratings) [3]
- Rates organizations A to F from a 0–100 score. Its methodology whitepaper gives the bands as A 90+, B 80–89, C 70–79, D 60–69, F below 60, the same as ours.
- It tunes its weights so lower grades line up with a higher chance of a data breach. Its whitepaper reports F-rated companies are 13.8× more likely to suffer a breach than A-rated ones. *(This is the vendor's own claim, not independently verified. SecurityScorecard's support page refused automated access, so these figures come from its methodology materials as quoted in search results.)*
- **Takeaway for us:** our bands match an industry rating, and grades can be tied to real-world outcomes. That calibration is what we don't have yet (Section 6).

### Microsoft Secure Score (Microsoft 365 security settings) [4]
- Shown as a **percentage** of the possible points achieved. Each recommended action is worth up to 10 points, and completing it earns them.
- **Takeaway for us:** Microsoft counts *up* from things you've done. We count *down* from problems seen, because a home user can't be expected to work through a settings checklist. Both reward fixing things with visible points, which is why our cards say how many points fixing each one adds back.

### CVSS (vulnerability severity) [5]
- Scores vulnerabilities from 0.0 to 10.0, then names bands: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.
- **Takeaway for us:** named severity tiers are the industry norm. We use three tiers with homeowner wording ("Act now", "Worth checking", "Just so you know") instead of CVSS's technical labels.

## 4. Why we made each choice

### Letter grades instead of a raw number
Everyone has had a school report card, so "B" or "F" needs no explanation, while "73 out of 100" invites the question "is that good?". Mozilla, SSL Labs and SecurityScorecard all use letters for the same reason. We keep the number visible ("73 out of 100 points") for people who want it.

### Start at 100 and deduct
A clean network should look clean. Starting at 100 means a household with no problems sees an A+ straight away, and every drop has a specific, named cause on an alert card. This mirrors Mozilla's baseline-of-100 model [1].

### Each problem takes a *share of what's left*, not a fixed number of points
Subtracting fixed points (100 − 25 − 25 − 25 − 25 = 0) has two problems:
- The score hits 0 quickly and stops changing, so a household with many problems sees no reward for fixing the first few.
- It's order-sensitive near zero and needs clamping.

Taking a share of what's left means the score never reaches 0 and **fixing any single problem always raises it**. It also matches a simple probability idea: if each problem has some independent chance of leading to harm, the chance that *none* does is the product of (1 − each chance). The score reads as "how much of the network is still in good shape".

### Penalty weights 25 / 10 / 3
The weights were chosen so the grade matches the message on the cards:
- **One "Act now" problem alone → 75 (C).** A single serious problem, such as a device talking to a known-bad server or a password sent unprotected, should clearly move a household out of the A/B range, like an SSL Labs cap [2].
- **Two "Act now" problems → 56 (F).** Two serious problems at once is a failing state.
- **One "Worth checking" → 90 (A-).** Worth a look, but the network is still in good shape.
- **"Just so you know" → 97 (A+ still).** Low-priority notes (internet scans, tracker lookups) are close to universal. Mozilla only gives extra credit once a site is already at an A [1], and the same idea applies here in reverse: background noise shouldn't cost a top grade.

### Each kind of problem counts at most twice
Some detectors, such as tracker lookups and port scans, can fire on many devices at once. Without a cap, one noisy category could fail the network even though the household has one thing to fix. This follows NIST's advice to limit the number of security decisions users face [8].

### Points come back with "Got it", "This is normal", or a quiet week
The grade should reflect *open* problems, not history. Giving points back when the household acts makes the grade a to-do list the household can finish, which keeps it from feeling hopeless. NIST found that feeling hopeless leads ordinary users to give up on security [8].

### Red / amber / green
In a randomized study of 480 adults, shoppers shown traffic-light food labels scored over 90% on questions about fat, sugar and salt, against 34–47% with no label or a single logo. The authors concluded that "the 'high, medium, low' text in combination with the traffic light color-coding scheme was effective at conveying nutrient information" [6]. Consumer focus groups in the UK also preferred the traffic-light label over the alternatives tested [7]. Our cards pair each color with words in the same way ("Act now", "Worth checking", "Just so you know"), so the meaning doesn't depend on color alone. We use red, amber and green **only** for severity and grade, so the colors keep their meaning (see `dashboard/static/css/style.css`).

## 5. Worked examples

| Open problems (in different categories) | Score | Grade |
|---|---|---|
| None | 100 | A+ |
| 1 × Just so you know | 97 | A+ |
| 3 × Just so you know | 91 | A- |
| 1 × Worth checking | 90 | A- |
| 2 × Worth checking | 81 | B- |
| 1 × Act now | 75 | C |
| 1 × Act now + 1 × Worth checking | 68 | D |
| 2 × Act now | 56 | F |
| 3 × Act now | 42 | F |

Because of the per-category cap, five "Worth checking" problems of the *same* kind score the same as two (81, B-).

## 6. Limits and open questions

1. **The weights aren't calibrated against outcomes.** SecurityScorecard tunes its weights against breach data [3]. We chose 25 / 10 / 3 by reasoning about what grade each situation *should* get. A future step: after the Week 7 seven-day baseline, check whether the grades match how serious the testers judge each situation to be.
2. **Two color scales disagree.** The letter's color comes from the letter (A/B green, C amber, D/F red, so red below 70), but the 7-day trend bars use `LABELS` in `analysis/health_score.py` (green 80+, amber 50–79, red below 50). A score of 65 shows a red "D" next to an amber bar. The two should share one set of bands. Moving `LABELS` to 80 / 70 would match the letters.
3. **Problems are treated as independent.** The share-of-what's-left formula assumes problems don't make each other worse. In reality, a malicious-server contact plus a big outbound data spike from the same device is worse than both apart. A possible fix is an extra penalty when two serious problems share a device.
4. **The grade hasn't been tested with homeowners.** The food-label study above used a mostly well-educated sample, and its authors warn the labels "may have been easier for this better educated sample to understand than for a lower literacy group" [6]. A short user test asking "what does this grade mean, and what would you do?" would confirm the grade reads as intended.
5. **School grading is US-centric.** A–F with 90/80/70/60 bands is familiar in the US but not everywhere. The plain-language labels and colors carry the meaning for readers who don't know that scale.

## Sources

1. Mozilla, "HTTP Observatory Scoring Methodology," MDN Web Docs. https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring
2. Qualys SSL Labs, "SSL Server Rating Guide" (version 2009r, 2025). https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide
3. SecurityScorecard, "Scoring Methodology" whitepaper and support materials. https://securityscorecard.com/white-paper/securityscorecards-scoring-methodology
4. Microsoft, "Microsoft Secure Score," Microsoft Learn. https://learn.microsoft.com/en-us/defender-xdr/microsoft-secure-score
5. FIRST, CVSS v3.1 Qualitative Severity Rating Scale, as reproduced by NIST NVD (https://nvd.nist.gov/vuln-metrics/cvss) and Sophos, "Prioritizing patching: A deep dive into frameworks and tools – Part 1: CVSS" (https://www.sophos.com/en-us/blog/prioritizing-patching-a-deep-dive-into-frameworks-and-tools-part-1-cvss)
6. Roberto, Bragg, Seamans, Mechulan, Novak and Brownell, "Evaluation of Consumer Understanding of Different Front-of-Package Nutrition Labels, 2010–2011," *Preventing Chronic Disease* 9:120015 (2012). https://www.cdc.gov/pcd/issues/2012/12_0015.htm
7. Which?, "Clearer nutrition labels needed to help people make healthier choices." https://www.which.co.uk/news/article/clearer-nutrition-labels-needed-to-help-people-make-healthier-choices-aPy0e2w931ec
8. Stanton, Theofanos, Prettyman and Furman, "Security Fatigue," *IT Professional* 18(5), 2016; NIST news release. https://www.nist.gov/news-events/news/2016/10/security-fatigue-can-cause-computer-users-feel-hopeless-and-act-recklessly

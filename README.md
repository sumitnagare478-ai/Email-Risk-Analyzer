# Email Risk Analyzer

A small rule-based Python program that reads emails from a CSV file, flags ones that look like phishing, gives each a risk score and a label (Low, Medium or High), and lists the reasons. Standard library only, no installs.

## Files

- `analyzer.py` - the program
- `emails.csv` - 10 sample emails I wrote (5 safe, 5 suspicious), each with the label I expected
- `results.csv` - output from running the program on the samples

All sample emails are fictional. Addresses use reserved `.example` domains, the IP `203.0.113.45` is from a range reserved for documentation, and the lookalike domains (`paypa1.com`, `micr0soft-support.net`) appear only as text and are never visited. No real personal data is used.

## How to run

```bash
python3 analyzer.py              # uses emails.csv
python3 analyzer.py my_file.csv  # or your own file
```

The CSV needs these columns: `id, expected, sender, subject, body, attachments` (separate several attachments with `;`).

## My rules

Each rule adds points and a reason. Score 6 or more is **High**, 3-5 is **Medium**, 0-2 is **Low**. A High label always needs at least two reasons (if there is only one, it is lowered to Medium).

| Rule | Points |
|------|--------|
| Urgent wording ("immediately", "account suspended", "final notice", "within 24 hours", ...) | +2 for one phrase, +3 for two or more |
| Mentions sensitive info (password, OTP, PIN, CVV, card number, bank details, login, ...) | +3 |
| Risky attachment type (.zip, .html, .exe, .scr, .docm, ...) | +3 |
| Any other attachment | +1 |
| Link goes to a raw IP address | +4 |
| Shortened link (bit.ly, tinyurl.com, ...) | +3 |
| Link domain imitates a known brand (e.g. paypa1.com) | +4 |
| Sender domain imitates a known brand | +4 |
| Link uses http instead of https | +1 |
| Generic greeting ("Dear customer") | +1 |

Links are pulled out with a regular expression (`https?://...` or `www....`). Brand imitation works by swapping look-alike characters (`1`->`l`, `0`->`o`, `3`->`e`, `5`->`s`, `4`->`a`) and checking whether a brand name such as `paypal` appears in a domain that is not the brand's real domain.

## Results

| ID | Type | Expected | Result | Score | Main reasons |
|----|------|----------|--------|-------|--------------|
| S1 | Safe | Low | Low | 0 | none |
| S2 | Safe | Low | Low | 0 | none |
| S3 | Safe | Low | Low | 1 | has a PDF attachment |
| S4 | Safe | Low | **Medium** | 3 | mentions "password" |
| S5 | Safe | Low | Low | 1 | http link |
| P1 | Suspicious | High | High | 16 | urgent words, password, paypal lookalike (link and sender), generic greeting |
| P2 | Suspicious | High | High | 10 | urgent words, card number and OTP, raw IP link |
| P3 | Suspicious | High | High | 8 | "final notice", .zip attachment, shortened link |
| P4 | Suspicious | High | High | 15 | password request, .html attachment, microsoft lookalike (link and sender) |
| P5 | Suspicious | Medium | **Low** | 0 | nothing found |

8 of 10 labels matched what I expected. Every High label lists at least three reasons, and not all safe emails were flagged (four of five stayed Low).

## One false alarm and one miss

**False alarm - S4 (safe, labelled Medium).** This is a genuine IT notice about a password policy. It says "password" several times, so the sensitive-info rule fired. But the email actually says IT will *never* ask for your password. The program only looks for keywords, not whether the email is *asking* for them, so it cannot tell a warning from a request. Looking for request patterns ("enter your password", "confirm your OTP") would fix this.

**Miss - P5 (suspicious, labelled Low).** This is a "boss needs gift cards" scam. It has no links, no attachments, no urgent keywords from my list and no password request, so nothing matched. Scams like this rely on social pressure and unusual requests ("buy gift cards and send me the codes"), not technical tricks. Adding phrases like "gift card" and "I cannot call", plus a check for free or mismatched sender domains, would catch it.

## Limitations

This is a teaching project, not a real spam filter. The keyword lists are short, the brand list is small, and it only reads plain text.

# Security

Please report a security problem in ownertrace through
[a private report on GitHub](https://github.com/chaipat-su/ownertrace/security/advisories/new), not in
a public issue. Say which commit you used, and add a small file or project that shows the problem.
Do not send code of a customer or an employer.

ownertrace is made to read code that nobody trusts yet. These are security problems:

- The scanned code is executed, imported or built.
- A file outside of the scanned directory is read, or a file in it is changed.
- A connection is made during a scan.
- Text from the scanned code runs as script in the HTML report, or as a formula in the CSV.
- A file stops or hangs the whole scan.
- A pull request hides its own changes from the comparison in a pipeline.

A wrong or missing row in a report is a normal bug. Open an issue for it.

There is no release yet, so fixes go to `main`.

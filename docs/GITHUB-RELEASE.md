# Publish through GitHub Releases (owner-controlled)

Do not put private project sources, credentials, reports from real projects, or personal backups into the repository. The included examples are synthetic.

1. Review the license (MIT is included) and confirm that you have the authority to distribute the code and branding. Create your own GitHub repository when ready. Choose its visibility yourself. Enable private vulnerability reporting if available. Use approved account sign-in; never share authentication tokens in chat.
2. Copy the **contents** of the SOUIE source directory to the repository root, including .github, but not any virtual environments or user data. Commit the code. The ordinary main-branch run verifies and builds without publishing.
3. Review all build jobs under Actions. Download the Windows portable and setup artifacts and the Linux package. Test on clean target devices and follow the release checklist. The native installer is unsigned unless you independently sign the verified result; never disable OS warnings.
4. When satisfied, create and push a matching annotated version tag, e.g. `git tag -a v1.0.0 -m "SOUIE 1.0.0"` then `git push origin v1.0.0`. The workflow validates the tag against the program version. It runs tests and package builds; only after all succeed will the draft job assemble the assets, generate checksums and create an unpublished draft. No published release is created automatically.
5. Inspect the draft assets and notes, confirm checksums, licensing, private-reporting channel, signing status, and actual installed-app tests. Publish from GitHub only after deciding any remaining limitations are acceptable. If a draft exists after a partial job, review it rather than replacing it blindly.
6. Later the official website can link directly to these versioned downloads. A download request is not an installed or active user; do not claim otherwise.

SHA-256 verification (run these commands in the asset download directory):

Windows PowerShell: `Get-FileHash .\SOUIE-v1.0.0.zip -Algorithm SHA256`

Linux: `sha256sum -c SHA256SUMS.txt` (all listed assets must be present).

# Uploading this project through a Git web interface

This repository is prepared for a browser-based first upload. The ZIP bundle contains the project files and Git hosting configuration, but intentionally excludes local Git history, build output, and generated private-key material.

1. Create a new, empty repository on your Git hosting site. Do not ask the site to generate a README, license, or .gitignore; those are already included here.
2. Extract stateful-offset-protocol-github-upload.zip.
3. Open the new repository and choose Add file > Upload files (or the equivalent upload action).
4. Drag the contents of the extracted stateful-offset-protocol folder into the upload area. Keep the files and folders at the repository root. Include the .github folder, .gitignore, .gitattributes, and .editorconfig.
5. Commit the upload to the main branch.

The browser upload creates the initial hosted commit under your signed-in account. It does not transfer local .git history; the prepared local folder is also initialized as a Git repository for normal command-line use.

The bundle intentionally omits target/, .git/, generated PKI directories, private keys, CSRs, seeds, and local state files. Cargo.lock, the test fixture, source, scripts, documentation, license, and CI workflow are included.
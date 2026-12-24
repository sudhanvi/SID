# Releasing SID to GitHub Marketplace

One-time setup (repository owner):

1. Enable two-factor authentication on the GitHub account.
2. Accept the GitHub Marketplace Developer Agreement (shown on the first release form).
3. Confirm `action.yml` is in the repository root and the repository is public.
4. Confirm the action name is unique on Marketplace; rename in `action.yml` if GitHub reports a clash.

Each release:

1. `python -m unittest discover -s tests` passes on `main`; CI is green.
2. Update `CHANGELOG.md`.
3. Tag and push:
   ```bash
   git tag -a v0.1.0 -m "SID v0.1.0"
   git push origin v0.1.0
   git tag -f v1 v0.1.0 && git push -f origin v1
   ```
4. GitHub, Releases, Draft a new release: choose `v0.1.0`, tick **Publish this Action to the GitHub Marketplace**, pick the primary category (Security) and a secondary one (Code quality), paste the changelog, and save as a **draft** first.
5. Review the draft, then publish. Users can reference `sudhanvi/SID@v1`, or a full commit SHA for strict pinning.

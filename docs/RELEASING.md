# Releasing SID to GitHub Marketplace

## One-time setup

1. Keep the repository public and keep the single Action metadata file (`action.yml`) at the repository root.
2. Confirm the action name is unique on GitHub Marketplace.
3. Accept the GitHub Marketplace Developer Agreement when prompted.
4. Configure two-factor authentication on the publishing account. GitHub requires it when publishing a Marketplace release.

## Each release

1. Start from an up-to-date `main` branch. Run the unit tests and confirm the GitHub Actions checks are green.
2. Update `CHANGELOG.md` and commit the release notes together with any release-specific code or metadata changes.
3. Create and push the semantic version tag from the commit containing those changes. For the initial `0.1.0` release:

   ```bash
   git tag -a v0.1.0 -m "SID v0.1.0"
   git push origin v0.1.0
   ```

4. Open the repository's Releases page and draft a release for `v0.1.0`. Select **Publish this Action to the GitHub Marketplace**, choose Security as the primary category and a suitable secondary category, paste the changelog entry, review the release, and publish it when ready.
5. Verify the release page and Marketplace listing after publication.

## Major-version tags

Do not create a `v1` tag for the `0.x` release. Users should reference `sudhanvi/SID@v0.1.0` until the first stable `1.0.0` release.

When SID reaches `1.0.0`, create the version tag and then point the major tag to the same release commit:

```bash
git tag -a v1.0.0 -m "SID v1.0.0"
git push origin v1.0.0
git tag -f v1 v1.0.0
git push -f origin v1
```

For later compatible `1.x` releases, move `v1` to the newest compatible release commit. Do not move a tag attached to an immutable GitHub Release; follow GitHub's immutable-release guidance for that repository instead.

For strict supply-chain pinning, consumers should use the full commit SHA rather than a movable version tag.

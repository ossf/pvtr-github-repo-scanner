# Privateer Plugin for GitHub Repositories

This application performs automated assessments against GitHub repositories using controls defined in the [Open Source Project Security Baseline](https://baseline.openssf.org). It reads the OSPS Baseline controls as a [Gemara](https://gemara.openssf.org) Layer 2 catalog and writes its results as Layer 5 evaluation logs.

Many of the assessments depend upon the presence of a [Security Insights](https://github.com/ossf/security-insights) file at the root of the repository, or `./github/security-insights.yml`.

## Catalog Versions

The scanner bundles multiple versions of the OSPS Baseline catalog. Select one in your [Privateer config](https://privateerproj.com/getting-started/quickstart/) under `policy.catalogs`:

- `osps-baseline`: always the latest bundled catalog (currently 2026-08). Use this to pick up new Baseline versions automatically.
- See the [catalog contract](./evaluation_plans/catalog_contract.go) to review the pinnable catalog versions.

> [!NOTE]
> Pinning catalog versions does not carry the same risks as software version pinning. Every release of the baseline is manually copied into this plugin. The content is used to tag steps to assessment requirements, then elevate their prose into the evaluation log.

## Work in Progress

Every assessment requirement in the bundled catalogs has a step implementation, though some return a needs-review result pending manual verification. [maturity-1](https://baseline.openssf.org) requirements are the most rigorously tested and are recommended for use. The results of these assessments are integrated into [LFX Insights](https://insights.linuxfoundation.org/project/k8s/repository/kubernetes-kubernetes/security), powering the [Security & Best Practices results](https://insights.linuxfoundation.org/docs/metrics/security/).

![alt text](kubernetes_insights_baseline.png)

Level 2 and Level 3 requirements are undergoing current development and may be less rigorously tested.

## Local Usage

To run the GitHub scanner locally, you will need the Privateer (`pvtr`) framework and the GitHub repository scanner plugin.

1. Install pvtr using one of the [pvtr installation methods](https://github.com/privateerproj/pvtr/blob/main/README.md#step-2-choose-your-installation-method).
2. Install the plugin from grc.store:

   ```sh
   pvtr install openssf/github-repo
   ```

3. Set `plugin: openssf/github-repo` in your config (see [example-config.yml](example-config.yml)), then run:

   ```sh
   pvtr run --config config.yml
   ```

### Using a downloaded or locally built binary

pvtr only runs plugins it has installed, so placing the binary next to pvtr is not enough. To use a binary from the [releases](https://github.com/ossf/pvtr-github-repo-scanner/releases) page or your own build, install it with `--local` first:

```sh
pvtr install --local ./github-repo
```

pvtr registers it as `local/github-repo`, so set `plugin: local/github-repo` in your config.

pvtr keeps installed plugins in `~/.privateer/bin` by default, alongside a `plugins.json` manifest. To keep them in your local development environment, pass the same --binaries-path to both `pvtr install` and `pvtr run` (for example `-b .` within that directory).

## Docker Usage

```sh
# build the image
docker build . -t local
docker run \
  -v ./config.yml:/.privateer/config.yml \
  -v ./evaluation_results:/.privateer/bin/evaluation_results \
  local
```

## GitHub Actions Usage

See the [OSPS Security Baseline Scanner](https://github.com/marketplace/actions/open-source-project-security-baseline-scanner)

## Optional AI Review of Security Insights Evidence

When an AI provider is configured, four security-assessment checks can review
the contents of evidence explicitly linked by Security Insights:

| Requirement | Security Insights evidence selected |
| --- | --- |
| OSPS-SA-01.01: design documentation | Project documentation's detailed guide |
| OSPS-SA-02.01: external interfaces | Project documentation's detailed and quickstart guides |
| OSPS-SA-03.01: security assessment | Repository security posture's self and third-party assessment evidence |
| OSPS-SA-03.02: threat modeling | Repository security posture's self and third-party assessment evidence |

This is document review, not repository-wide discovery or an independent
verification of the released software. Only HTTPS `github.com/.../blob/...`
and `raw.githubusercontent.com/...` file links in the repository being
assessed are supported. Each link's ref is used rather than silently reading
the default branch; a fully-qualified `refs/heads/<branch>` or
`refs/tags/<tag>` ref (as GitHub's "Raw" button now emits) is accepted, and any
other slash-containing ref must encode the slash as `%2F`. A slash inside a
fully-qualified branch or tag name must likewise be encoded, as in
`refs/heads/release%2Fv2/CHANGELOG.md`; an unencoded
`refs/heads/release/v2/CHANGELOG.md` is read as branch `release` and path
`v2/CHANGELOG.md`.
Query strings, credentials in URLs, and redirects are not supported. URL
fragments select no smaller scope: the entire declared file is reviewed.
Supported text formats are Markdown, AsciiDoc, reStructuredText,
plain text, JSON, YAML, and Protocol Buffers. Links within an artifact are not
followed.

- Without AI configuration, no additional evidence is fetched and deterministic
  evaluation is used. With no relevant Security Insights declaration, it is also
  used unchanged; the scanner does not search for alternative AI evidence, and a
  misconfigured provider cannot change the verdict for such a repository.
- Enabling AI never produces a worse verdict than the AI-disabled path. When
  declared evidence cannot be gathered - an unsupported URL host or format
  (including PDFs), a retrieval error, an unparseable Security Insights file, or
  evidence exceeding 16 distinct URLs or the 64 KiB JSON packet budget - the
  deterministic verdict is preserved rather than demoted. A comment-only or
  name-only assessment is not a gradeable declaration; a comment that denies an
  assessment was performed keeps the deterministic Failed.
- AI provider and response-validation failures return **NeedsReview** with low
  confidence and a message describing the deferral unless the deterministic
  verdict was **Passed**, in which case the deterministic verdict is preserved.
  AI-client construction failure follows the same rule when there is declared
  evidence to grade.
- A successful AI response can resolve a deterministic **NeedsReview** into a
  Passed or Failed verdict, but it cannot lower a deterministic **Passed**: the
  result is clamped to the AI-disabled verdict after model analysis, and the
  model's analysis is recorded as advisory evidence without changing the grade.
  Design passes are otherwise capped at medium confidence: documentary coverage
  is not proof that every released component was documented. AI NeedsReview
  verdicts use low confidence, even when the model reports high confidence in its
  deferral.
- For OSPS-SA-02.01, an AI pass recommendation returns **NeedsReview** with low
  confidence and an explicit request for human confirmation unless that would
  lower a deterministic **Passed**. Live tests showed inconsistent acceptance of
  insufficient interface documentation.
  The original model verdict, explanation, and citations remain in the AI
  evidence for review; they are recommendations, not the final scanner result.
  AI Failed and NeedsReview responses keep their normal result handling.
  This rule does not change the AI-disabled deterministic path.

The design check also now applies the release gate already used by the other
three checks. Release detection currently uses GitHub Releases, not tags alone
or releases distributed elsewhere.

Declared document contents are sent to the configured AI provider. Use this
option only when that provider is approved to process the repository's data.
AI judgments remain subject to error and require human review where assurance
or compliance decisions depend on them.

### Opt-in live prompt regression tests

The normal Go test suite does not call an AI provider. To replay captured
SI-declared evidence through an approved provider, set `PVTR_SA_LIVE_FIXTURE`,
`PVTR_SA_LIVE_MODEL`, `PVTR_SA_LIVE_BASE_URL`, and `PVTR_SA_LIVE_API_KEY`, then run:

```sh
go test ./evaluation_plans/osps/sec_assessment \
  -run '^TestSecurityAssessmentDeclaredEvidenceLive$' -count=1 -v
```

The fixture is a JSON array of cases with `name`, `behavior`, `material`, and
`want_result` fields. `material` is the captured evidence object supplied to
the model; `want_result` is the human-reviewed expected Gemara result, such as
`Needs Review` or `Passed`. Preserve the original SI declarations and document
source URLs when preparing fixtures. Set `PVTR_SA_LIVE_OUTPUT` to retain the
AI evidence for review; it includes the supplied document contents.

This isolates prompt and verdict handling from repository retrieval. It is
not a replacement for full scanner end-to-end tests, and passing a finite
set of cases does not guarantee model accuracy on other evidence.

## Best Practices Badge Integration

To use scan results with the OpenSSF Best Practices Badge, see the user guide in
[docs/best-practices-badge.md](docs/best-practices-badge.md).

## Contributing

Contributions are welcome! Please see our [Contributing Guidelines](.github/CONTRIBUTING.md) for more information.

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.

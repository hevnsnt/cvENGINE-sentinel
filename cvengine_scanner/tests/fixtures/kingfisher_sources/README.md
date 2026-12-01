# Kingfisher 2.20.0 output for the `source_scan` kind

Each `<name>.json` is the JSON report the pinned Kingfisher release (2.20.0, linux x64) wrote for one run of the Sentinel's own argv builder
(`cvengine_scanner.sources.scan_argv`, validators and `--blast-radius` on), and each `<name>.list.txt` is what a `--list-only` run printed.
Before they were committed, every secret value (each finding's `snippet` and its dependent captures) was replaced by a `FIXTURE-VALUE-nnn`
placeholder wherever it appeared, local paths by `/tmp/cvengine-source-fixture` or `/tmp/kingfisher`, and commit author names and email
addresses by placeholders. Everything else is Kingfisher's output as written.

| Fixture | Source read |
|---|---|
| `git_url.json` | `https://github.com/micksmix/SecretsTest.git`, a public repository of planted test values kept by Kingfisher's author, full history with `--repo-artifacts` |
| `git_url_since.json` | the same repository with `--since-commit` set to its second commit |
| `git_url_since_gone.json`, `git_url_since_gone.1.json` | the same repository with `--since-commit` set to a commit it does not have, then the full read the client falls back to |
| `github.json`, `github.list.txt` | `scan github --user micksmix`, excluded down to the same test repository; the listing is the user's repositories |
| `bitbucket.json`, `bitbucket.list.txt` | `scan bitbucket --workspace atlassian` held to one repository by excluding the rest by name (the clone cap of a subcommand without `--repo-clone-limit`) |
| `gitea.json`, `gitea.list.txt` | `scan gitea --organization gitea --api-url https://gitea.com/api/v1/`, held to one repository the same way |
| `huggingface.json`, `huggingface.list.txt` | `scan huggingface --huggingface-model hf-internal-testing/tiny-random-bert`; the listing is `--huggingface-user hf-internal-testing` |
| `docker.json` | `scan docker alpine:3.20` |
| `docker_archive.json` | `scan docker --archive` of an image saved with `docker save`, holding a planted test value built at run time |
| `archive.json` | `scan` of an uploaded `.tar.gz` holding the same planted value |
| `jira.json` | `scan jira --url https://jira.atlassian.com --jql 'text ~ "AKIA*"' --max-results 20` (public issues; read again without `--include-changelog`, which that site refuses to an anonymous reader) |
| `s3.json` | `scan s3 noaa-ghcn-pds --prefix readme` (a public bucket, read anonymously) |
| `gcs.json` | `scan gcs cloud-samples-data --prefix storage/encryption/` (a public bucket, read anonymously) |
| `confluence.json` | `scan confluence` against a local stand-in for the Confluence search API serving one page with a planted value; its address is shown as `https://wiki.example.com` |
| `azure_repos.json`, `azure_repos.list.txt` | `scan azure --azure-organization contoso` against a local stand-in for the Azure DevOps repository listing, which names the same public test repository as its one repository; its address is shown as `https://dev.azure.com` |
| `azure_blob.json` | `scan azure-blob` against the Azure Storage emulator (Azurite) holding one blob with a planted value; its address is shown as `https://devstoreaccount1.blob.core.windows.net` |

Confluence, Azure Repos and Azure Blob have no public endpoint that answers an anonymous reader, so those three runs used a local stand-in or the
emulator, with `--allow-internal-ips` added for the loopback address only. The GitLab subcommand is covered by the argv tests and the CI check of the
binary's help; its anonymous listing was rate limited when these were recorded.

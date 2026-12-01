# Contributing

Start from the reviewed baseline and work on a feature branch named
`feature/<contributor>/<task>`. Open a pull request with the base and tested
commit IDs, scope, test results, and any third-party licensing changes. Use
synthetic fixtures. Keep credentials, private memory, production databases,
and service backups outside Git.

Source synchronization and production releases are separate operations.
Record the tested commit and prior release in the release record. Use the
existing deployment authorization and roll back by redeploying the previous
approved artifact.

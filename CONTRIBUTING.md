# Contributing to FlareShield

Thanks for helping make AI applications safer! We welcome bug reports,
feature ideas, new scanners and additional attack payloads.

## Reporting Security Issues

**Do not** open a public GitHub issue for vulnerabilities. Email
`security@flarex.dev` with a description and proof-of-concept. We commit to
acknowledging within 72 hours and to coordinated disclosure.

## Development Setup

```bash
git clone https://github.com/flarex/flareshield.git
cd flareshield
composer install
vendor/bin/phpunit
```

## Pull Request Guidelines

- Follow PSR-12 + `declare(strict_types=1);` in every file.
- Add tests for every new scanner or validator. Realistic attack payloads
  are highly encouraged — see `tests/Unit/RoleOverrideScannerTest.php`.
- Keep public APIs backwards compatible within a major version (semver).
- Update `CHANGELOG.md` under `[Unreleased]`.
- Document any new config keys in `config/flareshield.php` and the README.

## Adding a Scanner

1. Implement `FlareX\FlareShield\Contracts\Scanner` (or extend `AbstractScanner`).
2. Register it in `config/flareshield.php` under `scanners` and add a weight.
3. Provide tests covering true positives **and** clean inputs (false-positive guard).

## Code of Conduct

Be respectful. Assume good intent. Critique code, not people.

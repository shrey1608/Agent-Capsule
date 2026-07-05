# TracerYX CI

The slim pilot repo has one release gate:

```bash
bash ci/check-traceryx.sh
```

It runs:

- ESLint.
- Next.js production build.
- Standalone server preparation.
- TypeScript typecheck.
- Playwright runtime and API tests.
- TracerYX release-layout audit.

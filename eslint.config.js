// ESLint 9 flat config. The build threshold lives here:
//   'error' -> fails the CI job      'warn' -> reported, does not block
// Each level was set from the triage recorded in docs/triage.md.
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  { ignores: ['node_modules/**', 'coverage/**', 'reports/**'] },
  pluginSecurity.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'commonjs',
      globals: { require: 'readonly', module: 'writable', process: 'readonly', __dirname: 'readonly', console: 'readonly' },
    },
    rules: {
      // Precise on this code base (every hit was a true positive) -> gate.
      'security/detect-child-process': 'error',
      'security/detect-eval-with-expression': 'error',
      'security/detect-non-literal-require': 'error',
      'security/detect-unsafe-regex': 'error',
      'security/detect-buffer-noassert': 'error',
      'security/detect-new-buffer': 'error',
      'security/detect-pseudoRandomBytes': 'error',
      // Measured as noisy on this code base -> report only (see report §6).
      'security/detect-object-injection': 'warn',
      'security/detect-non-literal-fs-filename': 'warn',
      'security/detect-possible-timing-attacks': 'warn',
      'security/detect-non-literal-regexp': 'warn',
    },
  },
];
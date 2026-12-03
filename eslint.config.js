import js from '@eslint/js';
import globals from 'globals';

const noComments = {
  meta: {
    type: 'problem',
    schema: [],
    messages: {
      comment: 'Comments are not allowed. Put the knowledge in docs/ and make the code say what it does.',
    },
  },
  create(context) {
    return {
      'Program:exit'() {
        for (const comment of context.sourceCode.getAllComments()) {
          if (comment.type !== 'Shebang') context.report({ loc: comment.loc, messageId: 'comment' });
        }
      },
    };
  },
};

export default [
  { ignores: ['dist/', 'node_modules/', 'coverage/', 'src/lib/public-suffix-list.js'] },
  js.configs.recommended,
  {
    rules: {
      'no-unused-vars': 'error',
      eqeqeq: 'error',
      'prefer-const': 'error',
      'no-var': 'error',
      curly: ['error', 'multi-line'],
      'no-warning-comments': 'off',
    },
  },
  {
    files: ['src/**/*.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.browser, ...globals.webextensions, chrome: 'readonly' },
    },
  },
  {
    files: ['scripts/**/*.{js,mjs}', 'test/**/*.js', 'eslint.config.js'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.node },
    },
  },
  {
    files: ['src/**/*.js', 'scripts/**/*.{js,mjs}', 'test/**/*.js'],
    plugins: { local: { rules: { 'no-comments': noComments } } },
    rules: { 'local/no-comments': 'error' },
  },
  {
    files: ['test/e2e/**/*.js'],
    languageOptions: { globals: { ...globals.node, ...globals.browser } },
  },
];

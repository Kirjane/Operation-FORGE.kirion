const { compileContext } = require('./context');

const PROVIDERS = { GIT: 'GIT' };

function resolveProvider(value) {
  const raw = String(value || PROVIDERS.GIT).trim().toUpperCase();
  if (raw === PROVIDERS.GIT) return PROVIDERS.GIT;
  throw new Error(`Unsupported semantic provider (${value}); Operation-FORGE v1 is Git-only (Notion removed).`);
}

function compileSemanticContext(root, route, manifest, options = {}) {
  const provider = resolveProvider(options.provider);
  const context = compileContext(root, route, manifest);
  return { ...context, provider };
}

function semanticProviderDoctor(root, manifest, options = {}) {
  try {
    const provider = resolveProvider(options.provider || process.env.PSB_SEMANTIC_PROVIDER);
    return { verdict: 'PASS', provider, warnings: [], errors: [] };
  } catch (err) {
    return { verdict: 'BLOCK', provider: null, errors: [err.message], warnings: [] };
  }
}

module.exports = { PROVIDERS, resolveProvider, compileSemanticContext, semanticProviderDoctor };

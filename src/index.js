'use strict';

const {
  stripControlChars,
  redactSecret,
  scrubText,
  sanitizeUrlForDisplay,
  shellQuote,
} = require('./redact');
const {
  stripTomlComment,
  parseCodexTomlSummary,
  checkEnvVars,
  checkClaudeSettingsText,
  checkCodexConfigText,
  checkLocalProxies,
  checkWindowsPolicyState,
  runLocalDoctor,
} = require('./local-doctor');
const {
  isLoopbackHostname,
  buildEndpointUrls,
  probeResponsesEndpoint,
  probeChatEndpoint,
  probeAnthropicMessages,
  runEndpointProbe,
} = require('./endpoint-probe');

module.exports = {
  stripControlChars,
  redactSecret,
  scrubText,
  sanitizeUrlForDisplay,
  shellQuote,
  stripTomlComment,
  parseCodexTomlSummary,
  checkEnvVars,
  checkClaudeSettingsText,
  checkCodexConfigText,
  checkLocalProxies,
  checkWindowsPolicyState,
  runLocalDoctor,
  isLoopbackHostname,
  buildEndpointUrls,
  probeResponsesEndpoint,
  probeChatEndpoint,
  probeAnthropicMessages,
  runEndpointProbe,
};

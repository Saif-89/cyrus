'use strict';

const { diag, DiagConsoleLogger, DiagLogLevel, trace } = require('@opentelemetry/api');
const { BasicTracerProvider, BatchSpanProcessor } = require('@opentelemetry/sdk-trace-base');
const { OTLPTraceExporter } = require('@opentelemetry/exporter-trace-otlp-http');
const { Resource } = require('@opentelemetry/resources');
const {
  SEMRESATTRS_SERVICE_NAME,
  SEMRESATTRS_SERVICE_VERSION,
  SEMRESATTRS_DEPLOYMENT_ENVIRONMENT,
} = require('@opentelemetry/semantic-conventions');

if (process.env.OTEL_DEBUG === 'true') {
  diag.setLogger(new DiagConsoleLogger(), DiagLogLevel.DEBUG);
}

const serviceName = process.env.OTEL_SERVICE_NAME || 'citadel-webmail';
const environment = process.env.CYRUS_ENVIRONMENT || 'production';
const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
  || 'http://tempo:4318/v1/traces';

const resource = new Resource({
  [SEMRESATTRS_SERVICE_NAME]: serviceName,
  [SEMRESATTRS_SERVICE_VERSION]: process.env.npm_package_version || '1.0.0',
  [SEMRESATTRS_DEPLOYMENT_ENVIRONMENT]: environment,
  'cyrus.component': 'the-citadel',
  'cyrus.warrior': 'The Citadel (Cyrus Mail)',
});

const traceExporter = new OTLPTraceExporter({
  url: otlpEndpoint,
  timeoutMillis: 5000,
});

const provider = new BasicTracerProvider({ resource });
provider.addSpanProcessor(new BatchSpanProcessor(traceExporter));

let started = false;

function startTelemetry() {
  if (started) return;
  started = true;
  try {
    provider.register();
  } catch (error) {
    console.error(JSON.stringify({
      level: 'warn',
      service: serviceName,
      msg: 'OpenTelemetry failed to start; the Citadel continues without traces',
      error: error.message,
    }));
  }
}

async function shutdownTelemetry() {
  if (!started) return;
  try {
    await provider.shutdown();
  } catch (error) {
    console.error(JSON.stringify({
      level: 'warn',
      service: serviceName,
      msg: 'OpenTelemetry shutdown failed',
      error: error.message,
    }));
  }
}

const tracer = trace.getTracer('citadel-webmail', '1.0.0');

module.exports = {
  startTelemetry,
  shutdownTelemetry,
  tracer,
};

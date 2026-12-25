//! Wrapper SpanExporter that observes batch sizes and tracks export success/error metrics.

use opentelemetry_sdk::{
    error::{OTelSdkError, OTelSdkResult},
    resource::Resource,
    trace::{SpanData, SpanExporter},
};

use crate::metrics::{
    self,
    labels::{ExportStatus, ExporterName},
};

#[derive(Debug)]
pub struct MetricsSpanExporter<E> {
    inner: E,
    exporter_name: ExporterName,
}

impl<E> MetricsSpanExporter<E> {
    pub fn new(inner: E, exporter_name: ExporterName) -> Self {
        Self {
            inner,
            exporter_name,
        }
    }
}

/// Counts the batch on drop, because the batch processor drops an export that hits
/// `max_export_timeout` instead of letting it return.
struct ExportOutcome {
    exporter_name: ExporterName,
    status: ExportStatus,
    batch_size: usize,
}

impl Drop for ExportOutcome {
    fn drop(&mut self) {
        metrics::registry::EXPORT_FLOW_SPANS_TOTAL
            .with_label_values(&[self.exporter_name.as_str(), self.status.as_str()])
            .inc_by(self.batch_size as u64);
    }
}

impl<E> SpanExporter for MetricsSpanExporter<E>
where
    E: SpanExporter,
{
    #[allow(refining_impl_trait)]
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let batch_size = batch.len();
        if batch_size > 0 {
            metrics::registry::EXPORT_BATCH_SIZE
                .get()
                .unwrap()
                .observe(batch_size as f64);
        }

        let mut outcome = ExportOutcome {
            exporter_name: self.exporter_name,
            status: ExportStatus::Error,
            batch_size,
        };
        let result = self.inner.export(batch).await;
        if result.is_ok() {
            outcome.status = ExportStatus::Ok;
        }

        result
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }

    fn shutdown(&self) -> Result<(), OTelSdkError> {
        self.inner.shutdown()
    }
}

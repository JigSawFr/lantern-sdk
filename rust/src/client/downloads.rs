//! Downloads (SPEC.md § 6.6): a file into a sink, resumed and checked.

use super::{Call, Client, DownloadSink, Error, Expected, Result, Transport, run_download};

impl<T: Transport> Client<T> {
    /// Downloads `url` (a route of this server, or another host: credentials
    /// go to the server's origin alone) into `sink`: resumed with a `Range`
    /// from what the sink holds, hashed as it arrives, and committed only once
    /// its size and SHA-256 are right.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] for a file that is not what its document says (the
    /// sink is reset); [`Error::Transport`] for a cut connection (what arrived
    /// is kept for the next try); any other error of the exchange.
    pub fn download(
        &mut self,
        url: &str,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
        resume: bool,
    ) -> Result<()> {
        let target = self.on_origin_or_absolute(url)?;
        let timeout = self.options.timeout;
        run_download(
            url,
            sink,
            expected,
            resume,
            &mut |offset| {
                let mut call = Call::get("download", "");
                call.url = Some(target.clone());
                call.statuses = &[];
                if offset > 0 {
                    call.headers.push(("Range", format!("bytes={offset}-")));
                }
                call.headers.push(("Accept", "*/*".to_owned()));
                let request = self.prepare(&call, &target)?;
                let response = self.transport.send(&request, timeout)?;
                self.last_spki.clone_from(&response.spki);
                Ok(response)
            },
            &Self::error,
        )
    }

    /// An app's file, checked against its `sha256` and `size` (SPEC.md § 6.1,
    /// § 6.6).
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download).
    pub fn download_app(
        &mut self,
        app: &crate::generated::models::App,
        sink: &mut dyn DownloadSink,
    ) -> Result<()> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download(
            &app.file,
            sink,
            Expected {
                sha256: &app.sha256,
                size,
            },
            true,
        )
    }
}

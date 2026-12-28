//! Live events over WebSocket: what an API server sends, and a client for it.

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue, Message};

use crate::{ClientError, ClientResult};

/// Which events to receive. An empty list means no restriction.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubscriptionFilter {
    /// Names as given by [`Event::type_name`].
    pub event_types: Vec<String>,
    /// Sender addresses in hex. Events without an address are then left out.
    pub addresses: Vec<String>,
}

/// Something that happened on the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Event {
    /// A block was committed.
    CheckpointEstablished { height: u64, state_root_hex: String },
    /// A transaction took effect.
    TxConfirmed { tx_hash_hex: String, address_hex: Option<String> },
    /// A transaction was processed but failed. Its nonce is used up.
    TxFailed { tx_hash_hex: String, address_hex: Option<String> },
    /// This reader was too slow, and that many events of any kind were dropped
    /// for it. Sent whatever the filter: look up what was missed by block.
    Missed { count: u64 },
}

impl Event {
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::CheckpointEstablished { .. } => "CheckpointEstablished",
            Self::TxConfirmed { .. } => "TxConfirmed",
            Self::TxFailed { .. } => "TxFailed",
            Self::Missed { .. } => "Missed",
        }
    }

    /// Whether `filter` lets this event through.
    #[must_use]
    pub fn matches(&self, filter: &SubscriptionFilter) -> bool {
        let address = match self {
            Self::Missed { .. } => return true,
            Self::CheckpointEstablished { .. } => None,
            Self::TxConfirmed { address_hex, .. } | Self::TxFailed { address_hex, .. } => address_hex.as_ref(),
        };
        (filter.event_types.is_empty() || filter.event_types.iter().any(|t| t == self.type_name()))
            && (filter.addresses.is_empty() || address.is_some_and(|a| filter.addresses.contains(a)))
    }
}

/// An open subscription.
pub struct Subscription {
    socket: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
}

impl Subscription {
    /// Connect to an API server, for example `ws://127.0.0.1:8733/ws`, and
    /// subscribe. `api_key` is needed only where the server requires one.
    ///
    /// # Errors
    /// The server cannot be reached or refuses the connection.
    pub async fn open(url: &str, api_key: Option<&str>, filter: &SubscriptionFilter) -> ClientResult<Self> {
        let failed = |reason: String| ClientError::ConnectionFailed { endpoint: url.to_string(), reason };
        let mut request = url.into_client_request().map_err(|e| failed(e.to_string()))?;
        if let Some(key) = api_key {
            let key = HeaderValue::from_str(key).map_err(|e| failed(e.to_string()))?;
            request.headers_mut().insert("x-api-key", key);
        }
        let (socket, _) = tokio_tungstenite::connect_async(request).await.map_err(|e| failed(e.to_string()))?;
        let mut subscription = Self { socket };
        subscription.add(filter).await?;
        Ok(subscription)
    }

    /// Also receive the events of another filter.
    ///
    /// # Errors
    /// The connection is gone.
    pub async fn add(&mut self, filter: &SubscriptionFilter) -> ClientResult<()> {
        let text = serde_json::to_string(filter).map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        self.socket.send(Message::Text(text)).await.map_err(|e| ClientError::SubscriptionClosed { reason: e.to_string() })
    }

    /// Wait for the next event.
    ///
    /// # Errors
    /// The connection closed, or the server sent an error.
    pub async fn next(&mut self) -> ClientResult<Event> {
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Text(text))) => {
                    return serde_json::from_str(&text).map_err(|_| ClientError::InvalidResponse { reason: text });
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err(ClientError::SubscriptionClosed { reason: "the server closed the connection".to_string() });
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(ClientError::SubscriptionClosed { reason: e.to_string() }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `29` §1.0e, D20: there is no "final", and no event says it.
    #[test]
    fn no_event_says_final() {
        let covered = Event::CheckpointEstablished { height: 1, state_root_hex: "aa".into() };
        assert!(!covered.type_name().contains("Final"), "{}", covered.type_name());
    }

    #[test]
    fn filters_select_by_type_and_address() {
        let block = Event::CheckpointEstablished { height: 1, state_root_hex: "aa".into() };
        let failed = Event::TxFailed { tx_hash_hex: "01".into(), address_hex: Some("bb".into()) };
        assert!(block.matches(&SubscriptionFilter::default()) && failed.matches(&SubscriptionFilter::default()));
        let address = SubscriptionFilter { addresses: vec!["bb".into()], ..Default::default() };
        assert!(failed.matches(&address) && !block.matches(&address));
        let blocks = SubscriptionFilter { event_types: vec!["CheckpointEstablished".into()], ..Default::default() };
        assert!(block.matches(&blocks) && !failed.matches(&blocks));
    }

    #[tokio::test]
    async fn an_unreachable_server_is_an_error() {
        assert!(Subscription::open("ws://127.0.0.1:1/ws", None, &SubscriptionFilter::default()).await.is_err());
    }
}

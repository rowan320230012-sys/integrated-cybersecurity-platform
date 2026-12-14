# ADR 0003: Webhook to GRC with an outbox, plus polling
**Status:** proposed
**Context:** GRC must react to findings and incidents (M10-03, M10-04), and may be down when they arrive (E08).
**Decision:** Save a notification with the record, deliver it in the background with growing retry delays (max 5 minutes). GRC can also poll `GET ...?since=`, which uses arrival time.
**Consequences:** Nothing is lost during an outage. Delivery is at-least-once, so GRC must ignore repeated IDs. Retries continue until delivered; there is no dead-letter queue yet.

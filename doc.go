/*
Package swt implements the Secure Webhook Token (SWT) specification defined in
IETF Internet-Draft [draft-knauer-secure-webhook-token-03].

SWT standardizes webhook authentication, delivery authorization, and payload
integrity verification over HTTP POST using JSON Web Tokens (JWT).

Key capabilities in alignment with Draft-03:
  - Cryptographic payload integrity: The request body hash (`webhook.hash`) is
    computed directly over the raw wire octets (no JSON re-serialization/normalization).
  - Cross-service replay defense: First-class Audience (`aud`) claim support,
    recommended for all deployments and required for asymmetric signatures.
  - Concurrency & timing-safe: Constant-time hash verification and goroutine-isolated
    HTTP handler execution.
  - Autonomous AI Agents & A2A: Protection for Model Context Protocol (MCP) and
    agentic reasoning loops against indirect prompt injection and payload poisoning.

[draft-knauer-secure-webhook-token-03]: https://datatracker.ietf.org/doc/draft-knauer-secure-webhook-token-03/
*/
package swt

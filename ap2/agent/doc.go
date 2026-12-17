// Package agent implements Shopping Agent key-isolation (`agent_sk` kept out of
// LLM tool context via opaque [MandateHandleID] references), pre-signing
// constraint enforcement, Human-Present escalation signals, and the normative
// AP2 v0.2 anti-double-spend Rejection Receipt lock.
package agent

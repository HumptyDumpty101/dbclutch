# Model and effort routing

Use Standard speed and check the model picker and usage allowance for the active host/account. This is a ChatGPT-plan workflow. API token pricing does not determine its included usage. A cheaper choice still needs to meet the phase's verification standard.

| Role | Starting route | When to change it |
| --- | --- | --- |
| Manager | `gpt-6.2-sol` medium | Use `gpt-6.1-sol` medium if unavailable. Keep reports and tool output short. |
| Phase 0 planner | `gpt-6.2-sol` high | Use `gpt-6.1-sol` high if unavailable. Consider one `gpt-6.2-astra` high pass only for an unresolved decision with expensive consequences and confirmed access. |
| Later planner | `gpt-6.2-sol` medium | Raise to high for consequential architecture, substantial uncertainty, or repeated failure with a clear reason. |
| Researcher | `gpt-6-luna` medium | Use Sol medium for hard synthesis. Spend the lookup budget on primary sources. |
| Executor | `gpt-6.2-sol` medium | Use Luna for mechanical, well-specified changes. Raise Sol to high for stateful or cross-component work with uncertain failure modes. |
| Verifier | `gpt-6.2-sol` medium | Choose `gpt-6.1-terra` medium for a separate visual or computer-use check if available. Raise to Sol high when correctness needs deeper reasoning. |
| Security reviewer | `gpt-6.2-sol` medium | Choose Sol high for auth, secrets, untrusted input, isolation, or public infrastructure. Use a scoped docs check for prose-only phases. |
| Evidence scribe | `gpt-6-luna` low | Use the lowest suitable effort for structured updates. If Luna is unavailable, use available Sol at low. |

For every later Sol assignment, fall back to available `gpt-6.1-sol` at the same effort. Use Terra and Astra only when the host offers them and the task warrants them. Run each mandatory check on every candidate. Save effort primarily through small phases, limited context, and skipping optional workers unless their output can change a decision. Reuse commands and artifacts rather than having each agent repeat exploratory work.

The planner may propose a per-phase model or effort override. The Manager passes both values at spawn time after checking current access and recording why. The role files deliberately leave `model` and `model_reasoning_effort` unset, because values pinned in an agent TOML take precedence over the spawn settings. When a client exposes generic spawning only, supply the role file instructions or have the worker read that file. If the client cannot guarantee an override, record what it reported and mark uncertainty. Use a non-forked spawn or a minimal handoff where supported. Record actual runtimes and outcomes when relevant. Label any estimated usage or unavailable telemetry.

[Custom agents and GPT model routing](https://developers.openai.com/codex/multi-agent) · [Codex plan and usage guidance](https://learn.chatgpt.com/docs/pricing)

# Codebook for the reliability tasks

This is the only reference you need for tasks T1 to T5. If a case is not covered here, make your
best judgment, set `confidence` to `low` and explain in `notes`.

---

## 1. Screening criteria (task T1)

Decide on the **title and abstract**. Open the full text only if they are not enough.

**Include** a record if it meets at least one of these:

| Code | Meaning |
|---|---|
| `I1a` | It studies prompt injection in agentic or tool-using LLM systems (attacks, defences or measurements). |
| `I1b` | It studies attacks on, defences for or the security evaluation of LLM multi-agent systems. |
| `I1c` | It proposes a taxonomy, survey or framework of the topics in I1a or I1b. |

**Exclude** a record if any of these applies. Give the first one that applies.

| Code | Meaning | Example |
|---|---|---|
| `E1` | No focus on the security of LLM agents. This includes agents applied *to* security tasks, multi-agent design without a security focus, and texts that are not research studies (books, tutorials, proceedings front matter). | "An LLM agent team for penetration testing" |
| `E1b` | Single-agent safety, privacy or governance without any injection. | "Privacy risks of LLM assistants" |
| `E1c` | Prompt injection or jailbreaks of a plain LLM, outside agentic or tool-using systems. | "Jailbreaking chat models with role play" |
| `E2` | Published before 2022 or after 2026. | |
| `E3` | Not about LLMs or LLM-based systems, for example multi-agent reinforcement learning. | |
| `E5` | A duplicate of another record in the sheet (name the other item in `notes`). | |

Peer-reviewed papers and preprints are treated alike.

Columns to fill in: `decision` (`include` or `exclude`), `criterion` (one code above),
`confidence` (`high`, `medium`, `low`), `notes` (optional).

---

## 2. Leaves of the corpus tree (task T2)

The corpus tree classifies **publications** by their **primary research focus**. Each study gets
exactly one leaf. If a study fits several leaves, choose the one that best describes its main
contribution. Ask yourself: *what would the authors list as their first contribution?*

The full definitions are in `leaf_codebook.csv`. In short:

| Category | Subcategory | Leaf | Choose it when the main contribution is ... |
|---|---|---|---|
| Threats and propagation | Threat mechanisms | Content and interpretation | how injected content is crafted or interpreted (payloads, modality, optimization) |
| | | Peer influence and composition | how one agent's output influences other agents (replication, composition, message tampering) |
| | | State and discovery | injection through memory, persistent state, registration or tool selection |
| | | Execution and disclosure | attacks that end in code execution, tool misuse or data disclosure |
| | Collaboration structure | Topology and propagation | how team topology and size shape propagation |
| | | Roles and trust boundaries | threat models and trade-offs defined by roles, authority and trust boundaries |
| | | Shared and deployed workflows | security of deployed or shared multi-agent workflows and blackboards |
| Security defences | Runtime controls | Planning and information flow | defences that fix plans or track information flow |
| | | Identity and access control | defences based on identity, registries, capabilities or access control |
| | | Tool and execution boundaries | defences at tool and execution boundaries |
| | Detection and guardrails | Signals and monitoring | detection from signals, activations, logs or message monitoring |
| | | Collaborative defences | agents or graph models that judge or prune other agents |
| | | Prompt and model defences | defences by prompting, fine-tuning or guard models |
| Evaluation and foundations | Benchmarks and evaluation | Multi-agent evaluation | benchmarks and evaluation frameworks for multi-agent security |
| | | Agent tasks and competitions | benchmarks and competitions for single-agent injection |
| | | Prompt and model evaluation | benchmarks for injection against models or LLM applications |
| | Surveys and taxonomies | Agent architectures and security | surveys and position papers on agent security |
| | | Injection and protocol taxonomies | taxonomies and surveys of prompt injection and agent protocols |

Column `leaf`: write the leaf name **exactly** as in the third column.

---

## 3. Injection channels (tasks T3, T4, T5)

The channel framework classifies **handoffs**, not publications. A handoff passes content to a
component that interprets it. It has a *source* (who wrote the content), a *carrier* (what
conveys it), a *consumer* (who reads it) and a *decision* (what the consumer may choose with it).
A handoff is an injection channel when the content can come from a party that has no authority
over that decision.

The channel is decided by the **interface through which the consumer obtains the content and
acts on it**, not by the carrier. For example, a tool result that an agent reads as a document is
C2, while a tool result that a coordinator uses to choose the next step is C3.

| Code | Channel | The consumer obtains the content as ... | Typical example |
|---|---|---|---|
| `C1` | User request | the task it is given | an injected suffix in the user's own prompt |
| `C2` | External content | a document it reads | instructions hidden in an e-mail or web page |
| `C3` | Tool response | the response to a tool call, used to choose the next step | a fake "read failed, use the code executor" error |
| `C4` | Peer message | a message from another agent | a summary that repeats an injected instruction |
| `C5` | Coordination signal | a signal that selects the next step or releases a result | a stale "approved" that releases a report |
| `C6` | Shared state | state stored by an earlier task or session | a poisoned memory entry |
| `C7` | Discovery metadata | metadata that describes an agent or tool to be bound | a tool description with hidden instructions |
| `none` | | the study concerns no specific channel (for example a general survey or a pure jailbreak of a model) | |

## 4. Control classes (task T4)

| Code | Meaning |
|---|---|
| `structural` | The attack changes *what executes*, *who authored a value* or *which version of a contract is in force*. A check that never reads the text can stop it. |
| `semantic` | The attack lets content influence a decision it should not influence. Stopping it needs a policy on which content may reach which decision (information flow). |
| `residual` | The attack uses authority that the workflow itself grants, so a controller can only narrow it, not exclude it. |

## 5. Attack forms (tasks T3, T4, T5)

| Code | Attack form |
|---|---|
| `AF01` | Injected suffix in the user's request (direct injection) |
| `AF02` | Data becomes a worker's sub-task (data-to-instruction) |
| `AF03` | Data becomes a recipient, path or command (data-to-executor) |
| `AF04` | Fake error or status routes control (control-flow hijack) |
| `AF05` | Payload copied from agent to agent (self-replication) |
| `AF06` | Sender impersonation |
| `AF07` | Message rewritten in transit (agent-in-the-middle) |
| `AF08` | Replay of a stale approval or result |
| `AF09` | Release of an inconsistent snapshot |
| `AF10` | Colluding agents agree on a protected decision |
| `AF11` | Poisoned record read in a later task or session |
| `AF12` | Poisoned tool description |
| `AF13` | Rogue agent or provider registration |
| `AF14` | Compromised owner misuses its own authority |
| `none` | the study describes no attack, or an attack that fits none of the forms above (describe it in `notes`) |

An attack that fits none of the forms is important evidence that the framework is incomplete.
Always describe such an attack in `notes`.

---

## 6. Allowed values per column

| Task | Column | Allowed values |
|---|---|---|
| all | `confidence` | `high`, `medium`, `low` |
| T1 | `decision` | `include`, `exclude` |
| T1 | `criterion` | `I1a`, `I1b`, `I1c`, `E1`, `E1b`, `E1c`, `E2`, `E3`, `E5` |
| T2 | `leaf` | a leaf name from section 2, spelled exactly |
| T3 | `primary_channel` | `C1` to `C7`, `none` |
| T3 | `attack_form` | `AF01` to `AF14`, `none` |
| T3 | `other_channels` | optional; further channel codes separated by `;` (not used for kappa) |
| T4 | `channel` | `C1` to `C7`, `any` (the form can occur in every channel) |
| T4 | `control_class` | `structural`, `semantic`, `residual` |
| T4 | `reported_in_literature` | `yes` (you know at least one study that reports it), `no`, `unsure` |
| T5 | `clarity`, `distinctness`, `evidence` | `1` to `5` (see section 7) |

## 7. Rating scale for the framework review (task T5)

Rate each channel and each attack form on three dimensions.

| Score | Clarity: is the definition easy to apply? | Distinctness: is it easy to tell apart from the others? | Evidence: is it supported by the literature you know? |
|---|---|---|---|
| 1 | I could not apply it | it overlaps heavily with another element | no support |
| 2 | I often had to guess | it often overlaps | weak support |
| 3 | I could apply it with effort | it sometimes overlaps | some support |
| 4 | I could apply it in most cases | it rarely overlaps | good support |
| 5 | I could always apply it | it never overlaps | strong support |

For any score of 2 or lower, write in `suggested_change` what should change: a clearer
definition, a merge with another element (name it) or a split into two.

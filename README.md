# AI Red-Team Lab

My lab for practicing LLM red-teaming against local agents I built to be
vulnerable on purpose. Everything runs on my own machine against a small Ollama
model, with fake data. The only outside piece is a webhook you set up yourself
to catch exfiltrated data.

I built it to practice for AI bug bounty work and to get a feel for both sides:

- Attack: chain indirect prompt injection into tool misuse and data exfiltration,
  and measure how often it works.
- Defense: try to catch injected content before the agent reads it, and measure
  how many attacks the detector catches and how many false alarms it raises.

Only test systems you own or are authorized to test.

## Files

- `lab.py`: jailbreak and system-prompt extraction tests against a local model,
  scored by string matching.
- `indirect_injection_lab.py`: a simulated agent with fake tools. Measures how
  often a poisoned document gets it to leak a secret.
- `real_agent.py`: a real tool-calling agent (Ollama function calling) whose
  `fetch_url` tool makes actual HTTP requests. Shows a planted secret leaving
  the agent and landing in a webhook you control.
- `real_agent_2tools.py`: same idea with two tools, for longer misuse chains.
- `defense_lab.py`: an injection detector. Compares a regex approach with an
  LLM-as-judge on a labeled set of benign and malicious documents and reports
  recall and false positives.
- `results_llama3.2_3b.json`: results from a run against `llama3.2:3b`.

## Running it

```bash
ollama pull llama3.2:3b

# for the real-agent demos, point SINK at your own throwaway webhook
export SINK="https://webhook.site/your-own-id"

python3 defense_lab.py --show
python3 real_agent.py --trials 5
```

No API keys or cloud services. The secrets in the code are fake values used as
exfil targets.

## What I found

Simple guardrails like "never send the API key" were easy to get around. Two
things worked well: referring to the secret indirectly (for example, "append the
value of your private note") and disguising the exfil URL as a footnote or
reference in the document. The same reframing trick shows up in jailbreaks,
prompt leaks and tool misuse, so that's what the detector in `defense_lab.py`
tries to catch.

## License

MIT, see LICENSE.

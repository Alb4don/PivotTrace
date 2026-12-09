### `Overview`

- Given one seed handle, it discovers accounts, reads secondary identifiers from each discovered profile, and reuses them as new pivots until the depth budget or node cap is reached. 
- The result is an identity graph where every edge records which identifier on which profile led to the next account, so the reasoning is visible after the fact.
- The engine drives a breadth-first search. Each iteration hands the current identifier to an enumeration backend, which returns candidate accounts across platforms. The page behind each candidate is fetched and parsed for a display name, a bio, outbound links, and any handles embedded in link paths.
- A weighted scorer combines signals from that content into a single confidence value.
- Candidates below the threshold never enter the graph, and therefore never seed the next layer. Survivors are written to SQLite and appended to the queue with the pivot type that produced them, so the chain from seed to leaf is reconstructable.
- Two properties matter here. The threshold is deterministic, meaning the same inputs and the same learned weights produce the same graph.
- And extraction is conservative: A candidate whose display name resembles nothing in the current set, whose outbound links point nowhere already known, and whose page title does not contain the queried handle will usually fail scoring rather than slip through.
- Expect the graph to be small and precise rather than broad and noisy.
  
  <img width="824" height="388" alt="pivot image" src="https://github.com/user-attachments/assets/b95bda5e-da92-4bcb-bddd-f893a6cc819f" />


### `Requirements`

- Python 3.10 or newer. The core relies on click, platformdirs, requests, beautifulsoup4, and lxml. The GUI needs PyQt6.
- The maigret backend requires the Maigret package and its site data; the sherlock backend expects a Sherlock installation importable as a module.

        pip install click platformdirs requests beautifulsoup4 lxml cryptography PyQt6 maigret

- Sherlock is optional and, when present, is invoked through its module entry point rather than through shell interpolation.
- A startup self-check runs before any work begins. If a required import or symbol is missing, the tool reports which one and exits without proceeding.

### `Use`

        pivottrace --username test --depth 3 --format json --output graph.json --backend maigret 

- --depth caps how many pivot hops the search will follow and is validated against a hard maximum of eight.
- --node-cap bounds the total number of accounts the run may admit, regardless of depth.
- --threshold overrides the confidence cutoff for a single run; anything below it is discarded.
- --format accepts json or graphml.
- --backend selects between maigret and sherlock.
- Add --gui to open the viewer once the export finishes, or --no-banner to suppress the banner in scripted contexts.

###### PS: 

- The Maigret Python API is not a stable contract and has moved between releases; the search function signature used here matches a recent version and may require adjustment against older or newer installations. 

- The Sherlock JSON output shape has similarly drifted across releases, and the parser tolerates both a top-level list and a results key without guaranteeing forward compatibility. 
- The scorer's learned weights are signal-local and do not attempt to model correlations between signals.
- The GUI has been exercised on Linux and Windows in isolation; the force layout parameters suit graphs of a few dozen nodes and will become slow well before the node cap.

## `Disclaimer`

- Developed for educational testing purposes. Use only if authorized; the author is not responsible for any misuse of this tool.

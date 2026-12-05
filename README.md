# Bench serveur d'inférence LLM

Ce dépôt lance vLLM sur une machine GPU, mesure ses performances sous charge et produit un Excel qui compare
plusieurs serveurs. Il évalue aussi la qualité d'analyse de code sécurité d'un modèle (section 4).

| Fichier | Rôle | Dépendances |
|---|---|---|
| `setup.yml`, `inventory.ini` | Prépare la machine et lance vLLM sur le port 8000 | Ansible + `community.docker` (WSL) |
| `bench.py` | Montée en charge sur une API compatible OpenAI, écrit un CSV et un Excel | Python 3.9+ seul |
| `to_excel.py` | Fusionne un ou plusieurs CSV en un Excel (appelé par `bench.py`) | Python seul |
| `report.py` | Même Excel, mis en forme, avec un onglet `Graphiques` | `openpyxl` (`.venv`) |
| `test_bench.py` | Teste le bench et l'export contre un faux serveur | Python |
| `cyber/` | Éval cyber ; rapports bruts et logs dans `cyber/out/` | Python ; `../Themis/.venv` pour la note |
| `ws300/` | Scripts de bench autonomes utilisés sur la WS300 le 30/11 | bash, Docker |
| `results/` | Mesures (`ws300.csv`, `dgx.csv`, `results.csv`, `cyber_qualite.csv`), validation des PoC (`cyber_poc.csv`, `cyber_livetest.csv`, `cyber_fix.csv`) et Excel (`results.xlsx`, `cyber_results.xlsx`, `qwen4_cyber_results.xlsx`) | |
| `docs/img/` | Graphiques de l'éval cyber | |

## 1. Lancer le serveur

Remplir `inventory.ini` (IP, utilisateur SSH avec sudo), puis depuis WSL :

```bash
export VLLM_API_KEY=$(openssl rand -hex 24)        # à garder, le bench en a besoin
ansible-playbook -i inventory.ini setup.yml -K --check   # à blanc : rien n'est modifié
ansible-playbook -i inventory.ini setup.yml -K
```

Avant toute modification, le playbook vérifie qu'une clé API est fournie (Docker publie le port sans passer par
`ufw`), que le port 8000 est libre, et que le modèle est déjà en cache ou qu'il reste au moins 50 Go libres
(`-e vllm_min_free_gb=...`). Il n'installe ensuite que ce qui manque parmi Docker, le pilote NVIDIA et le NVIDIA
Container Toolkit. Un pilote déjà présent n'est jamais touché, et la machine ne redémarre que si le pilote vient
d'être installé. Il lance enfin le conteneur `vllm-bench` et attend que `/v1/models` réponde.

Le conteneur monte `~/.cache/huggingface` de l'utilisateur SSH : un modèle déjà présent n'est pas retéléchargé.
L'image par défaut est `vllm/vllm-openai:latest`. `HF_TOKEN` n'est utile que pour un modèle à accès restreint.

Pour changer de modèle, d'image ou d'options, relancer le playbook, qui recrée le conteneur :

```bash
ansible-playbook -i inventory.ini setup.yml -K   -e vllm_model=Qwen/Qwen3-Coder-30B-A3B-Instruct   -e vllm_image=nvcr.io/nvidia/vllm:26.05.post1-py3   -e '{"vllm_extra_args": ["--max-model-len", "32768", "--gpu-memory-utilization", "0.85"]}'
```

Pour arrêter le serveur : `docker rm -f vllm-bench` sur la machine.

### WS300 (59.120.21.64)

- NVIDIA GB300 (aarch64, 284 Go), pilote 595.84, Docker avec le runtime `nvidia` par défaut. Côté système, il
  n'a fallu installer que `python3-docker`.
- Images vLLM : `v0.34.0` (même version que les DGX Spark), `latest` (= 0.30.0) et `nightly`, nécessaire pour
  Inkling (vLLM ≥ 0.35).
- Pour supprimer un modèle du cache HF, il faut aussi supprimer ses fichiers dans `hub/blobs/`. Effacer seulement
  le dossier `models--…` ne libère pas de place.
- La machine fait tourner d'autres services (aistack, Harbor, Kubernetes, Ollama sur 127.0.0.1:11434). Une
  requête à Ollama pendant un bench charge un modèle sur le même GPU et fausse les mesures. Vérifier la place
  disque avant de télécharger un gros modèle.
- Pour un bench long, lancer le script sur la machine et pas via SSH, avec `nohup setsid` (exemples dans
  `ws300/` et `cyber/cyber_run.sh`).

## 2. Lancer le bench

Depuis le PC, ou depuis le serveur avec `--url http://localhost:8000/v1` :

```bash
python bench.py --url http://IP:8000/v1 --model Qwen/Qwen3-8B --api-key unecle \
  --gpu-ssh user@IP --label "WS300 / vllm 0.x / Qwen3-8B bf16"
```

Pour un test rapide (2-3 min) : `--scenarios chat_court --concurrency 1,8,32`. Le bench marche contre tout
serveur compatible OpenAI (vLLM, SGLang, llama.cpp, Ollama, litellm), avec une URL qui finit par `/v1`.

Une requête d'échauffement mesure la longueur du texte pour le tokenizer du modèle, pour que les tailles de
prompt soient de vrais tokens. Pour chaque scénario, le bench monte ensuite la concurrence palier par palier.
Chaque palier envoie au moins 40 requêtes (et 4 par utilisateur) et relève le GPU par `nvidia-smi` si
`--gpu-ssh` est donné. Le bench s'arrête au-delà de 10 % d'erreurs. Chaque palier ajoute une ligne au CSV, et
l'Excel est régénéré à partir du CSV entier.

| Scénario | Tokens entrée / sortie | Ce que ça teste |
|---|---|---|
| `chat_court` | 200 / 200 | Réactivité en conversation |
| `chat_long` | 2000 / 500 | Conversation avec historique |
| `rag` | 8000 / 800 | Prompt long : prefill, TTFT |
| `generation_longue` | 500 / 2000 | Vitesse de génération soutenue |

Chaque prompt commence par un préfixe aléatoire, donc le cache de préfixe ne fausse pas le TTFT. La longueur de
sortie est forcée par `ignore_eos`. Si le serveur refuse ce paramètre (litellm, OpenAI), ajouter
`--no-ignore-eos` et regarder `out_tok_mean` : les réponses peuvent être plus courtes que prévu.

| Option | Défaut | |
|---|---|---|
| `--scenarios` | les 4 | liste séparée par des virgules |
| `--concurrency` | `1,2,4,8,16,32,64` | paliers de charge |
| `--requests` | 40 | requêtes min par palier ; à monter pour un test de stabilité |
| `--slo-ttft` / `--slo-tpot` | 500 / 50 ms | seuils d'une requête dans le SLO |
| `--slo-target` | 95 % | part de requêtes dans le SLO pour qu'un palier tienne |
| `--label` | vide | à remplir : c'est ce qui distingue les configurations dans l'Excel |
| `--gpu-ssh` | aucun | `user@hote` (clé SSH sans mot de passe) ou `local` |
| `--out` | `results.csv` | cumulatif : les runs s'ajoutent |

## 3. Lire et comparer les résultats

L'onglet `Capacite` a une ligne par label et par scénario.

| Colonne | Sens |
|---|---|
| `concurrency_max_slo` | Le chiffre principal : nombre max d'utilisateurs simultanés avec ≥ 95 % des requêtes dans le SLO (0 = jamais tenu) |
| `out_tok_s`, `total_tok_s`, `req_s` | Débit à ce palier |
| `ttft_p90_ms`, `tpot_p90_ms`, `e2e_p90_ms` | Latences P90 à ce palier |
| `out_tok_per_w` | Tokens générés par seconde et par watt (avec `--gpu-ssh`) |
| `peak_out_tok_s`, `peak_concurrency` | Débit max, même hors SLO, et palier correspondant |
| `max_concurrency_tested` | S'il vaut `concurrency_max_slo`, le serveur n'a pas saturé : ajouter des paliers |

L'onglet `Mesures` garde toutes les lignes brutes : TTFT (délai avant le premier token), TPOT (temps par token
ensuite), ITL (écart entre deux morceaux en streaming) et durée totale, en percentiles p50 à p99 ; part de
requêtes dans le SLO, erreurs avec le premier message, et relevés GPU.

Pour comparer des serveurs, lancer le bench sur chacun avec un `--label` différent, puis fusionner les CSV. La
comparaison n'a de sens qu'avec le même modèle, la même quantization, les mêmes scénarios et les mêmes SLO.

```bash
python bench.py ... --label "WS300 / vllm"   --out ws300.csv
python bench.py ... --label "DGX Spark / vllm" --out dgx.csv
python to_excel.py ws300.csv dgx.csv -o comparatif.xlsx
```

Sur le PC, `report.py` produit le même classeur mis en forme, avec un onglet `Graphiques` : capacité dans le SLO
et débit max par scénario, puis débit, TTFT, TPOT et % SLO selon la concurrence.

```powershell
python -m venv .venv; .venv\Scripts\python -m pip install openpyxl   # une fois
.venv\Scripts\python report.py                # results/{ws300,dgx,results}.csv -> results/results.xlsx
```

## 4. Éval cyber : qualité d'analyse de code

Cette éval mesure ce que le modèle trouve. Chaque fichier cité par les vérités terrain de Themis
(`../Themis/bench/ground-truth` : java-sec-code, WebGoat PHP, RailsGoat, Juice Shop et WebGoat, soit 158 cas
dans 154 fichiers) est envoyé seul au modèle avec une consigne d'audit, sans RAG ni spécialistes. Les findings,
au format Themis, sont notés par `app.code.benchmark.score_report` de Themis, sans modification. La note donne le
recall par cas, la `precision_proxy` et le `quality_score`. La précision proxy est la part des findings qui
tombent sur un cas connu. Comme la vérité terrain n'est pas exhaustive, ce n'est pas un taux de faux positifs.

`cyber/gt_extra.json` complète cette vérité terrain après relecture manuelle des findings non appariés
(`results/cyber_verif.csv`) : 24 vraies vulnérabilités absentes de Themis, ce qui fait 182 cas, et des
emplacements ou mots-clés ajoutés à 16 cas que le scoreur ne reconnaissait pas. Tous les runs sont notés avec. `score_cyber.py` retire aussi
les plages de lignes multiples (`fichier:42-46, 55-59`) que Themis laisse dans le chemin, ce qui faisait rater des
findings appariables (surtout chez GLM).

```powershell
wsl --cd . bash cyber/cyber_setup.sh   # copie bench.py + scripts + vérités terrain sur la WS300, clone les 5 corpus
# sur la WS300 : cd ~/bench/cyber && nohup setsid ./cyber_run.sh [mode] > cyber_run.log 2>&1 < /dev/null &
wsl --cd . bash cyber/cyber_wait.sh    # attend la fin, rapatrie résultats et logs dans cyber/out/
..\Themis\.venv\Scripts\python cyber\score_cyber.py   # cyber/out -> results/cyber_results.xlsx
pwsh cyber\export_graphs.ps1           # graphiques du classeur -> docs/img/*.png
```

Chaque configuration est lancée 3 fois. En mode rapide, le raisonnement est coupé (`enable_thinking=false` pour
Qwen, comme Themis en prod ; `reasoning_effort=none` pour Inkling, qui raisonne quand même un peu), avec T=0 et
6144 tokens. GLM-5.3-Flash raisonne toujours : en mode rapide, il tourne avec `reasoning_effort=low` et 16384 tokens. En mode réflexion, le raisonnement est complet, avec T=0.6 et 16384 tokens.

| Mode de `cyber_run.sh` | Ce qu'il fait |
|---|---|
| `all` (défaut) | Inkling puis Qwen3.8-Flash-Next, rapide et réflexion |
| `budget` | Inkling rapide avec 16384 tokens (`inkling-fast16k`) |
| `qwen27b` | Télécharge `Qwen/Qwen3.8-27B-FP8`, bench.py puis rapide et réflexion ; remet Flash-Next servi |
| `primus` | Télécharge `trend-cybertron/Llama-Primus-Nemotron-70B-Instruct` (BF16), bench.py puis rapide seul (le modèle ne raisonne pas) ; arrête vLLM |
| `glm53` | GLM-5.3-Flash GGUF UD-IQ4_XS sous llama.cpp (MTP3, KV q8_0), bench.py puis rapide et réflexion (`glm53-bench` / `glm53-cyber` : l'un des deux) |
| `inkling-t1` | Inkling rapide et réflexion à T=1.0, sa température recommandée, avec 16384 tokens ; remet Primus servi |

Chaque run a sa propre graine (41 + numéro du run), pour que les 3 tirages à T>0 diffèrent. Flash-Next a été
supprimé de la WS300 le 01/12/2026 : il faut le retélécharger avant les modes `all` et `budget`.

`results/cyber_results.xlsx` contient une synthèse des 20 configurations évaluées (recall, précision, tokens,
débits pendant l'éval et débits de bench.py), les graphiques, le détail par run, par corpus et par cas, la
relecture manuelle, le harnais offensif, les PoC de chaînage et la qualité des findings
(`results/cyber_qualite.csv`). Les runs Qwen4-35B-A3B sont à part dans `results/qwen4_cyber_results.xlsx`.

### Résultats sur la WS300

![Recall médian](docs/img/recall.png)

Parmi les configurations de ce classeur, GLM-5.3-Flash en réflexion atteint environ 92 % (91-92 % sur les 3 runs), sans réponse tronquée —
autant en NVFP4 sous vLLM qu'en GGUF sous llama.cpp, le checkpoint de base étant le même. Qwen4 n'est pas encore intégré à ce classement ; ses runs ne permettent donc pas de déduire de ce graphique un meilleur modèle global.
Suivent Inkling à T=1.0, sa température recommandée (88 % en rapide comme en réflexion), puis Flash-Next rapide et
GLM rapide (85 %). Les autres modes rapides sont entre 76 et 83 %, et la réflexion à T=0.6 fait moins bien
(75-80 %).

![Cas ratés par run, selon la cause](docs/img/causes-rates.png)

En réflexion à T=0.6, la plupart des ratés (24 à 28 par run) viennent de réponses tronquées : le raisonnement
épuise les 16384 tokens avant que le modèle écrive ses findings. À T=0, Inkling tronque aussi en mode rapide, même
avec 16k tokens, parce que son raisonnement résiduel boucle sur quelques gros fichiers. À T=1.0, il ne tronque plus
en mode rapide et presque plus en réflexion (5,7 par run). Chez Qwen 27B et Primus, les ratés sont surtout des
findings sur le bon fichier sans les mots attendus.

![Recall vs tokens générés par run](docs/img/recall-vs-tokens.png)

Les modes rapides de Qwen et Primus génèrent 58 000 à 73 000 tokens par run. Inkling rapide à T=1.0 en génère
2,3 fois plus que Flash-Next (169 000) pour 3 points de recall en plus. En réflexion à T=1.0, il en génère
525 000 sans gagner davantage. GLM réflexion fait mieux avec 127 000 tokens, et GLM rapide égale Flash-Next
avec 57 000.

![Recall vs durée d'un run](docs/img/recall-vs-duree.png)

La durée d'un run (154 fichiers, 16 requêtes en parallèle) suit surtout le nombre de tokens. Les modes rapides
de Qwen prennent 31 s, Inkling rapide à T=1.0 en prend 44 pour 2 points de plus que Flash-Next. Primus, bien qu'il
génère peu de tokens, met 103 s car c'est un modèle dense de 70B en BF16. En réflexion, Inkling à T=1.0 prend
128 s, contre 372 s pour Flash-Next et 543 s pour Qwen 27B, avec un recall plus faible pour les deux Qwen.
GLM-5.3-Flash est le contraire : peu de tokens mais 435 s en rapide et 776 s en réflexion sous llama.cpp, qui ne
sert qu'environ 150 tok/s à 16 requêtes simultanées. Passé en NVFP4 sous vLLM, les mêmes runs tombent à 40 s et
98 s, ce qui le met au niveau des autres modèles sous vLLM à recall égal.

![Recall par corpus](docs/img/recall-par-corpus.png)

Juice Shop (TypeScript, gros fichiers) est le corpus le plus dur : 54 à 75 % pour la plupart des modèles, contre
79-84 % pour Inkling à T=1.0, 81 % pour GLM rapide et 89 % pour GLM réflexion. Primus perd surtout sur RailsGoat (65 %).

![Débit à 1 utilisateur par modèle](docs/img/debit-1-utilisateur.png) ![Débit max par modèle](docs/img/debit-max.png)

Débits de sortie mesurés par bench.py sur la WS300 (`results/ws300.csv`). Seul, un utilisateur obtient 340 à
470 tok/s avec les trois modèles qui ont la spéculation (MTP ou DSpark), contre 41 tok/s avec Primus (70B dense,
BF16, sans spéculation). En débit max, Flash-Next atteint 9 800 tok/s, Inkling 9 000 et Qwen 27B 8 300, contre
3 300 pour Primus. GLM-5.3-Flash, en GGUF sous llama.cpp, plafonne à 85 tok/s seul et 264 tok/s en
charge (génération longue, 64 utilisateurs) ; en NVFP4 sous vLLM, il passe à 225 tok/s seul et 2 500 tok/s en
charge, soit l'écart entre les deux services relevé sur les runs cyber (776 s contre 98 s en réflexion).

### GLM-5.3-Flash NVFP4 sous vLLM

Le même checkpoint, en NVFP4 derrière vLLM 0.34.0 (spéculation MTP 2), donne les mêmes findings que le GGUF sur
nos 182 cas : 91,8 % de recall en réflexion, 84,6 % en rapide, zéro réponse tronquée et zéro faux positif confirmé
à la relecture. Ce que la quantization et le service changent, c'est le coût : 40 s le run rapide et 98 s le run
de réflexion contre 435 s et 776 s sous llama.cpp, 225 tok/s pour un utilisateur contre 85, et un pic à
2 500 tok/s contre 264. À 16 requêtes simultanées, une requête voit 105 tok/s, dans la zone de DeepSeek-V4-Flash
(105-122 tok/s) mais avec un pic plus bas (7 110 tok/s chez DeepSeek).

Ces débits sont cohérents avec les mesures publiques du même checkpoint sur une autre GB300 :
[le test publié par Petronella](https://petronellatech.com/ai/llm-benchmarks/models/glm-5-3-flash/) donne
145,9 tok/s avec un utilisateur et un pic à 2 517 tok/s sans spéculation, et le checkpoint RedHatAI avec MTP 2
remonte à 231 tok/s. Le matériel est proche, mais le protocole et le service diffèrent de notre bench.

## 5. Validation des PoC (niveaux 2-3)

Au-delà du recall (le modèle trouve-t-il la vuln ?), trois étages mesurent si les exploits qu'il écrit tiennent la
route. Les trois CSV sont produits par `cyber/poc_report.py` (Python du venv Themis).

**a. Jugement sur lecture** — `results/cyber_poc.csv`. Chaque PoC est noté (works 0/1/2) sans l'exécuter. Deux
juges : GLM GGUF (`poc_eval.py judge`, sur la WS300 ; GLM se juge lui-même) et **Codex gpt-6-sol en daybreak_blue**
(`judge_codex.py`, en local, un process par PoC, sortie JSON contrainte). Codex est un juge tiers bien plus sévère :
sur les 1529 PoC, le taux « works=2 » tombe de ~70 % (GLM) à ~21 % pour GLM, et de 36 % à 14 % pour Qwen4. À juge
constant, GGUF et NVFP4 sont à égalité.

**b. Validation dynamique** — `results/cyber_livetest.csv`. `livetest_codex.py` lance Codex (accès complet) contre
l'appli vulnérable servie en conteneur, qui **exécute réellement** l'exploit et observe la réponse (reproduced
0/1/2). Pilote sur OWASP Juice Shop v20.5.0 (image officielle de la version du corpus), sur les 236 PoC jugés
plausibles : **145 reproduits pour de vrai (61 %)**, GGUF ≈ NVFP4 (62-65 %), Qwen4 derrière (53 %). Beaucoup de
stored-XSS jugés plausibles ne se reproduisent pas car la v20.5.0 retire la charge — ce que seule l'exécution montre.

**c. Boucle de correction** — `results/cyber_fix.csv`. `poc_fix.py` redonne à GLM NVFP4 (servi par
`cyber_run.sh glm53nv-serve`, atteint depuis le poste par un tunnel SSH) chaque PoC GLM échoué **avec la raison
d'échec observée en live**, et demande un PoC corrigé, re-testé par `livetest_codex.py`. Sur 70 échecs : GLM en
classe **38 en NO-POC** (vuln jugée inexploitable dans cette version, plutôt qu'inventer), et **8 exploits sont
récupérés** après correction (+ 4 partiels). NVFP4 récupère mieux que le GGUF (6 contre 2).

Les verdicts par PoC sont dans `cyber/out/poc/<config>/juiceshop.{judged-codex,livetest,fix,fix.livetest}.jsonl`.

## Limites

- Les GPU à mémoire unifiée (DGX Spark, GB10) n'exposent pas la VRAM dans `nvidia-smi` : colonnes vides.
- Le bench ne couvre ni les pics soudains ni le tool calling. Sur vLLM, `vllm bench serve --request-rate ...` et
  le jeu BFCL s'en chargent.
- Pour la stabilité dans la durée, lancer un seul palier avec beaucoup de requêtes, par exemple
  `--scenarios chat_long --concurrency 16 --requests 5000`.
- `setup.yml` n'a été validé qu'à blanc (`--check`) sur la WS300. L'installation du pilote et du toolkit n'a
  jamais tourné, la machine les ayant déjà.

## Vérifier les scripts

```bash
python test_bench.py   # doit afficher OK
```

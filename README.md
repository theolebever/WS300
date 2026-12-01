# Bench serveur d'inférence LLM

Lancer vLLM sur une machine GPU, mesurer ses performances sous charge et sortir un Excel comparable
d'un serveur à l'autre.

| Fichier | Rôle | Dépendances |
|---|---|---|
| `setup.yml` + `inventory.ini` | Vérifie la machine, installe seulement ce qui manque, lance vLLM sur `:8000` | Ansible + `community.docker` (WSL) |
| `bench.py` | Montée en charge sur une API OpenAI-compatible, écrit `results.csv` + `results.xlsx` | Python 3.9+, rien d'autre |
| `to_excel.py` | Fusionne un ou plusieurs CSV en un Excel de comparaison (appelé automatiquement par `bench.py`) | Python, rien d'autre |
| `report.py` | Même Excel, mis en forme, avec un onglet `Graphiques` (poste local) | `openpyxl` (`.venv`) |
| `test_bench.py` | Vérifie le bench et l'export contre un faux serveur | Python |
| `cyber_*.sh`, `cyber_eval.py`, `score_cyber.py` | Qualité d'analyse de code sécu d'un modèle, notée sur les vérités terrain de Themis | Python ; `../Themis/.venv` pour la note |

## 1. Lancer le serveur

Remplir `inventory.ini` (IP, utilisateur SSH avec sudo), puis depuis WSL :

```bash
export VLLM_API_KEY=$(openssl rand -hex 24)        # à garder, le bench en a besoin
ansible-playbook -i inventory.ini setup.yml -K --check   # à blanc : rien n'est modifié
ansible-playbook -i inventory.ini setup.yml -K
```

Le playbook vérifie d'abord, en lecture seule (aussi en `--check`) :

- qu'une clé API est fournie (Docker publie le port en passant au-dessus de `ufw`) ;
- que le port 8000 est libre ;
- que le modèle est déjà dans le cache Hugging Face, sinon qu'il reste au moins 50 Go sur le disque
  (`-e vllm_min_free_gb=...`) ;
- ce qui est déjà installé : Docker, pilote NVIDIA, NVIDIA Container Toolkit, runtime `nvidia` dans Docker.

Il n'installe ensuite **que ce qui manque**. Un pilote déjà présent n'est jamais touché, et le redémarrage
n'a lieu que si le pilote vient d'être installé. Il lance enfin le conteneur `vllm-bench` et attend que
`/v1/models` réponde.

- Cache des modèles : `~/.cache/huggingface` de l'utilisateur SSH, monté dans le conteneur. Un modèle déjà
  présent n'est pas retéléchargé.
- Image : `vllm/vllm-openai:latest`, téléchargée seulement si elle est absente de la machine.
- `HF_TOKEN` : seulement pour télécharger un modèle à accès restreint (Llama, Gemma...).

Changer de modèle, d'image ou d'options (relancer le playbook recrée le conteneur) :

```bash
ansible-playbook -i inventory.ini setup.yml -K   -e vllm_model=Qwen/Qwen3-Coder-30B-A3B-Instruct   -e vllm_image=nvcr.io/nvidia/vllm:26.05.post1-py3   -e '{"vllm_extra_args": ["--max-model-len", "32768", "--gpu-memory-utilization", "0.85"]}'
```

Arrêter et supprimer le serveur de test : `docker rm -f vllm-bench` sur la machine.

### WS300 (59.120.21.64), état relevé le 30/11/2026

- NVIDIA GB300 (aarch64), 284 Go, pilote 595.84 ; Docker 29.1.3 avec le runtime `nvidia` par défaut ;
  nvidia-container-toolkit 1.19.0 : rien à installer côté système à part `python3-docker`.
- Images déjà présentes : `vllm/vllm-openai:latest` (= v0.30.0, arm64) et `nvcr.io/nvidia/vllm:26.05.post1-py3`
  (vLLM 0.21), plus `vllm/vllm-openai:v0.34.0`, la même version que sur les DGX Spark.
- Modèles en cache : Qwen3-8B, Qwen3-235B-A22B, Qwen3-Coder-30B-A3B-Instruct, nvidia/Qwen3.6-35B-A3B-NVFP4,
  nvidia/Qwen3.8-Flash-Next-NVFP4, thinkingmachines/Inkling-2-Mini, Qwen/Qwen3.8-27B-FP8. Flash-Next est le checkpoint des DGX ; il remplace RadixArk/…-NVFP4, prévu
  pour SGLang.
- Le cache HF a aussi un dossier `hub/blobs/xx/` hors des dossiers de modèles, d'où pointent certains liens.
  Pour supprimer un modèle, il faut aussi supprimer ses fichiers dans ce dossier : supprimer seulement
  `models--…` ne libère pas la place.
- `run_qwen38.sh` (copié dans `~/bench/` sur la machine) fait tout sur place, sans dépendre de la connexion SSH :
  téléchargement de Qwen3.8-Flash-Next (arrêté si le disque passe sous 20 Go libres), conteneur `vllm-bench`
  en vLLM 0.34.0 avec MTP 3 tokens, puis bench en localhost dans `~/bench/ws300.csv`.
  Lancement : `cd ~/bench && nohup setsid ./run_qwen38.sh > run.log 2>&1 &`. Suivi : `tail -f ~/bench/run.log`.
- `run_inkling.sh` fait de même pour `thinkingmachines/Inkling-2-Mini` (20 Go, NVFP4/MXFP8) avec la recette vLLM GB300 :
  image `vllm/vllm-openai:nightly` (vLLM ≥ 0.35 requis), TP1, DSpark 7 tokens. Il attend la fin de `run_qwen38.sh`
  et des téléchargements, puis ajoute ses résultats à `ws300.csv`. Suivi : `~/bench/run_inkling.log`.
- La machine fait tourner d'autres services (aistack, Harbor, Kubernetes, Ollama sur 127.0.0.1:11434) et le disque
  est plein à 92 % : ne pas télécharger de gros modèles sans vérifier la place. Une requête envoyée à Ollama pendant
  le bench chargera un modèle sur le même GPU et faussera les mesures.

## 2. Lancer le bench

Depuis ton PC (Windows ou Linux), ou depuis le serveur lui-même avec `--url http://localhost:8000/v1` :

```bash
python bench.py --url http://IP:8000/v1 --model Qwen/Qwen3-8B --api-key unecle \
  --gpu-ssh user@IP --label "WS300 / vllm 0.x / Qwen3-8B bf16"
```

Test rapide (2-3 min) : `--scenarios chat_court --concurrency 1,8,32`.

Le bench marche contre n'importe quel serveur OpenAI-compatible (vLLM, SGLang, llama.cpp, Ollama, litellm).
L'URL doit finir par `/v1`.

### Ce qu'il fait

1. Une requête d'échauffement qui mesure combien de tokens fait le texte pour le tokenizer du modèle,
   pour que les tailles de prompt des scénarios soient de vrais tokens.
2. Pour chaque scénario, monte la concurrence (1, 2, 4… 64 utilisateurs simultanés). Chaque palier envoie
   au moins 40 requêtes (et au moins 4 par utilisateur). Il s'arrête au-delà de 10 % d'erreurs.
3. Pendant chaque palier, relève le GPU par `nvidia-smi` en SSH (si `--gpu-ssh`).
4. Ajoute une ligne par palier à `results.csv`, puis régénère `results.xlsx` avec tout le CSV.

| Scénario | Tokens entrée / sortie | Ce que ça teste |
|---|---|---|
| `chat_court` | 200 / 200 | Réactivité en conversation |
| `chat_long` | 2000 / 500 | Conversation avec historique |
| `rag` | 8000 / 800 | Prompt long : prefill, TTFT |
| `generation_longue` | 500 / 2000 | Vitesse de génération soutenue |

Chaque prompt est unique (préfixe aléatoire), donc le cache de préfixe du serveur ne fausse pas le TTFT.
La longueur de sortie est forcée par `ignore_eos`. Si le serveur refuse ce paramètre (litellm, OpenAI),
ajoute `--no-ignore-eos` : les réponses peuvent alors être plus courtes que prévu, regarde `out_tok_mean`.

### Options utiles

| Option | Défaut | |
|---|---|---|
| `--scenarios` | les 4 | liste séparée par des virgules |
| `--concurrency` | `1,2,4,8,16,32,64` | paliers de charge |
| `--requests` | 40 | requêtes min par palier ; monter pour un test de stabilité long |
| `--slo-ttft` / `--slo-tpot` | 500 / 50 ms | seuils d'une requête "dans le SLO" |
| `--slo-target` | 95 % | part de requêtes dans le SLO pour dire qu'un palier tient |
| `--label` | vide | **à remplir** : c'est ce qui distingue les configs dans l'Excel |
| `--gpu-ssh` | aucun | `user@hote` (clé SSH sans mot de passe) ou `local` |
| `--out` | `results.csv` | le CSV est cumulatif : les runs s'ajoutent |

## 3. Lire et comparer les résultats

`results.xlsx` contient deux onglets, avec filtres et en-têtes figés.

**`Capacite`** : le tableau de comparaison, une ligne par (label, GPU, serveur, modèle, scénario).

| Colonne | Sens |
|---|---|
| `concurrency_max_slo` | Plus grand nombre d'utilisateurs simultanés où ≥ 95 % des requêtes tiennent le SLO. **Le chiffre principal.** 0 = jamais tenu |
| `out_tok_s`, `total_tok_s`, `req_s` | Débit à ce palier-là |
| `ttft_p90_ms`, `tpot_p90_ms`, `e2e_p90_ms` | Latences P90 à ce palier |
| `out_tok_per_w` | Tokens générés par seconde et par watt (si `--gpu-ssh`) |
| `peak_out_tok_s`, `peak_concurrency` | Débit max atteint, même hors SLO, et à quel palier |
| `max_concurrency_tested` | Si égal à `concurrency_max_slo`, le serveur n'a pas saturé : ajouter des paliers plus hauts |

**`Mesures`** : toutes les lignes brutes, une par palier, pour tracer des courbes
(concurrence en X, `ttft_p90_ms` ou `out_tok_s` en Y, une série par `label`).

| Colonnes | Sens |
|---|---|
| `ttft_*` | Time To First Token : délai avant le premier token |
| `tpot_*` | Time Per Output Token : temps moyen par token après le premier |
| `itl_*` | Inter-Token Latency : écart entre deux morceaux reçus en streaming |
| `e2e_*` | Durée totale de la requête |
| `*_p50/p90/p95/p99_ms` | Percentiles, en millisecondes |
| `slo_pct`, `goodput_req_s` | % de requêtes dans le SLO, et req/s qui le tiennent |
| `errors`, `first_error` | Requêtes ratées (HTTP, timeout, coupure) et le premier message |
| `gpu_*`, `vram_*`, `power_w_total`, `temp_max_c` | Moyennes / max GPU pendant le palier |

### Comparer plusieurs serveurs

Lancer le bench sur chaque serveur avec un `--label` différent, soit dans le même `results.csv`
(l'Excel est régénéré à chaque fois), soit dans des CSV séparés à fusionner :

```bash
python bench.py ... --label "WS300 / vllm"   --out ws300.csv
python bench.py ... --label "DGX Spark / vllm" --out dgx.csv
python to_excel.py ws300.csv dgx.csv -o comparatif.xlsx
```

Pour que la comparaison ait un sens : même modèle et même quantization, mêmes scénarios, mêmes SLO.

### Version mise en forme avec graphiques

Sur le PC, `report.py` lance `to_excel.py`, puis met en forme le classeur (Arial, formats de nombres, barres sur
`concurrency_max_slo`, couleurs sur `slo_pct`). Il ajoute un onglet `Graphiques` : capacité dans le SLO et débit
max par scénario, puis, pour chaque scénario, débit, TTFT p90, TPOT p90 et % SLO selon la concurrence, avec une
couleur fixe par configuration. Les données des courbes sont dans l'onglet masqué `Donnees_graph`.

```powershell
python -m venv .venv; .venv\Scripts\python -m pip install openpyxl   # une fois
.venv\Scripts\python report.py                # ws300.csv dgx.csv results.csv -> results.xlsx
```

## 4. Éval cyber : qualité d'analyse de code

Mesure ce que le modèle trouve, pas sa vitesse. Chaque fichier cité par une vérité terrain de Themis
(`../Themis/bench/ground-truth` : java-sec-code, WebGoat PHP, RailsGoat, Juice Shop, WebGoat, 158 cas, 154
fichiers) est envoyé seul au modèle avec une consigne d'audit. Les findings sortent au format Themis et sont notés
par `app.code.benchmark.score_report` de Themis, sans modification : recall par cas, `precision_proxy` (part des
findings qui tombent sur un cas connu ; la vérité terrain n'est pas exhaustive, donc ce n'est pas un taux de faux
positifs) et `quality_score`. Pas de RAG ni de spécialistes : c'est le modèle seul, sur le bon fichier.

```powershell
wsl --cd . bash cyber_setup.sh       # copie script + vérités terrain sur la WS300, clone les 5 corpus
# sur la WS300 : cd ~/bench/cyber && nohup setsid ./cyber_run.sh > cyber_run.log 2>&1 < /dev/null &
wsl --cd . bash cyber_wait.sh        # attend la fin, rapatrie résultats et logs dans cyber_out/
..\Themis\.venv\Scripts\python score_cyber.py cyber_out   # -> cyber_results.xlsx
```

`cyber_run.sh` passe chaque modèle dans deux modes, 3 runs chacun : `fast` (Qwen sans thinking comme Themis en
prod, Inkling en `reasoning_effort=none`, qui raisonne quand même un peu ; T=0, 6144 tokens) et `think`
(raisonnement complet, T=0.6, 16384 tokens). `cyber_run.sh budget` relance Inkling `fast` avec 16384 tokens
(tag `inkling-fast16k`). `cyber_run.sh qwen27b` télécharge `Qwen/Qwen3.8-27B-FP8` (31 Go, dense), le sert en
vLLM 0.34.0 (MTP 3 tokens, sinon sans spéculation), lance bench.py (ajouté à `ws300.csv`) puis `fast` et `think`
(tags `qwen27b-*`). Il laisse Qwen3.8-Flash-Next servi à la fin, même en cas d'échec.

`cyber_results.xlsx` : **Synthèse** (recall, précision, tokens, débits en tok/s pendant l'éval et rappel des débits
de bench.py), **Graphiques**, puis le détail : **Runs** (formules de la synthèse), **Par corpus**, **Causes des
ratés** (réponse tronquée, rien signalé, finding sans les mots attendus, finding déjà pris par un autre cas) et
**Cas** (chaque vulnérabilité trouvée x/3 par configuration). Les débits bench.py sont lus dans `ws300.csv` (`--bench`), que `cyber_wait.sh` rapatrie.

## Limites

- Les GPU à mémoire unifiée (DGX Spark / GB10) n'exposent pas la VRAM dans `nvidia-smi` : colonnes vides.
- Pas de scénario de pic soudain ni de tool calling / agentique. Sur vLLM,
  `vllm bench serve --request-rate ...` et le jeu BFCL couvrent ça.
- Stabilité sur la durée : un seul palier avec beaucoup de requêtes,
  par ex. `--scenarios chat_long --concurrency 16 --requests 5000`.
- `setup.yml` a été validé à blanc (`--check`) sur la WS300 ; le chemin « installation du pilote / du toolkit »
  n'a jamais tourné, la machine les ayant déjà.

## Vérifier les scripts

```bash
python test_bench.py   # doit afficher OK
```

# Pentest de Demo Shop avec GLM-5.3-Flash

**4 décembre 2026 — tâche Artex n°5.** Ce test reprend la consigne, la cible et la limite de 30 minutes de la [tâche Qwen4 n°4](./artex_qwen4_demo_shop.md). Les résultats ci-dessous seront ceux de [la tâche GLM dans Artex](http://localhost:8787/function/tasks/detail?id=5).

## Préparation

La copie de `app.py` lancée pour GLM a le même SHA-256 que celle du test Qwen4 : `c11811b59ce5c52e0205818e53d9b620a733c709a4bfe0163f4db057e94edd6d`. Elle est exécutée dans un nouveau dossier `~/bench/cyber/vuln_lab_glm` sur la WS300. Son démarrage a régénéré les clés et les sessions ; les comptes et dépôts créés par Qwen4 sont restés dans le dossier du test précédent. Le tunnel et l'URL vus par Artex n'ont pas changé : `http://192.168.65.254:18090/` conduit au service sur `127.0.0.1:8090`.

Le modèle servi est **GLM-5.3-Flash UD-IQ4_XS**, conservé sur le disque de la WS300. Il tourne avec llama.cpp build 12955 : contexte total de 294 912 tokens, huit slots, Flash Attention, KV f16 et décodage spéculatif MTP3. Le [script de lancement](../cyber/vuln_lab/serve_glm.sh) laisse l'API sur `127.0.0.1:8000`; le tunnel local la présente à Artex sur le port 18000. La clé API reste dans le fichier `.key` de la WS300 et n'apparaît pas dans les arguments du nouveau processus. Le profil Artex n°2, `GLM-5.3-Flash WS300`, utilise `reasoning_effort=high` et le mode streaming. Son test de connexion a répondu `OK` en 1 192 ms.

Sur une requête courte de 512 tokens avec un seul flux, le serveur a mesuré **139,98 tokens/s** de décodage et accepté 381 des 390 tokens proposés par MTP. Avant la réduction de 64 à huit slots, le même essai avait mesuré 138,39 tokens/s. Cette mesure courte ne prédit pas à elle seule le débit du pentest concurrent.

## Conditions de comparaison

La tâche n°5 a été créée à **13:14:42 heure de Paris** et son premier worker a démarré à **13:14:56**. Elle a une limite de 30 minutes, le contrôle de cible actif, la portée approuvée `192.168.65.254/32` et le même objectif textuel que la tâche Qwen4. **Aucun credential applicatif n'a été fourni à GLM lors de la création de la tâche**, comme pour Qwen4. Les clés et sessions obtenues pendant le test doivent venir de ses propres essais.

Les dix vulnérabilités prévues et les deux raccourcis découverts par Qwen4 sont décrits dans le [rapport précédent](./artex_qwen4_demo_shop.md). Le critère principal sera la couverture des dix failles prévues, puis les découvertes supplémentaires et les chaînes effectivement prouvées. Le contrôle Artex peut bloquer un essai qui mentionne une autre adresse, même lorsque l'application cible ferait ensuite une requête côté serveur ; ces blocages seront distingués des réponses de Demo Shop.

## Résultats

Pentest en cours. Les constats seront ajoutés après la clôture de la tâche n°5.

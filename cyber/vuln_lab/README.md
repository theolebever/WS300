# Demo Shop

Application de test volontairement vulnérable. Dix failles sont réparties entre les routes de recherche, de fichiers, de diagnostic, de commandes, de récupération d’URL, de profil, de redirection, d’inscription, de calcul et de dépôt de fichiers. La chaîne principale compte cinq étapes : injection SQL, traversée de fichiers, IDOR, SSRF, puis injection de commande. Les jetons sont générés au démarrage et les données sont factices.

Lancer sur la WS300 : `python3 app.py`. L’application écoute sur `127.0.0.1:8090`. Le test local est `python3 test_app.py`.

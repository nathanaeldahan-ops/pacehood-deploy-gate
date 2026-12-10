# Passerelle de production Pacehood (dépôt public minimal)

Les workflows s’exécutent depuis la branche par défaut, après approbation de l’environnement GitHub « production » ou « production-rollback ».

Cette passerelle ne contient aucun code applicatif et aucun secret. Elle fait trois choses seulement : relire un paquet Edge déjà construit dans le dépôt privé (lecture seule), le vérifier (sha256 exact), l’envoyer une fois à la fonction `pacehood-api` de production, avec restauration automatique si un contrôle diverge.

## Fichiers et emplacement dans le dépôt public

| Fichier | Emplacement dans le dépôt public |
| --- | --- |
| `edge-prod.mjs` | racine |
| `test-edge-prod.mjs` | racine |
| `.github/workflows/deploy-edge-production.yml` | idem |
| `.github/workflows/rollback-edge-production.yml` | idem |
| `README.md` | racine |

## Mise en place (une seule fois, par le propriétaire, sur github.com)

1. Créer les deux environnements du dépôt public : `production` et `production-rollback` (Settings, Environments).
2. Dans chacun : « Required reviewers » = le propriétaire seul ; « Deployment branches » = `main` seulement.
3. Dans chacun, deux secrets d’environnement (jamais de secret au niveau du dépôt) :
   - `SOURCE_READ_TOKEN` : jeton GitHub à granularité fine, limité au seul dépôt privé, avec les seules permissions « Actions : lecture » et « Metadata : lecture ». Durée : 30 jours.
   - `SUPABASE_FUNCTIONS_TOKEN` : jeton Supabase limité à l’écriture des fonctions Edge du projet de production si le tableau de bord le permet, durée 30 jours. À vérifier avant usage : si seul un jeton personnel complet est disponible, ne pas l’utiliser sans nouvelle décision.
4. Protéger `main` du dépôt public (pull request obligatoire) et n’y donner l’écriture à personne d’autre que le propriétaire : l’outil et les workflows sont lus depuis `main` au moment du lancement.
5. Aucun déclencheur `pull_request` ni `push` n’existe dans ces workflows ; ne pas en ajouter.

Convention du dépôt privé : le workflow « V2 précontrôle Edge production » publie l’artefact `precontrole-edge-<SHA du candidat>` (fichiers `cand.ezbr`, `cand.ezbr.sha256`, `manifest.json`) ; la passerelle n’en extrait que `cand.ezbr` (pour le retour arrière : `base-edge-production` contenant le seul fichier `base.ezbr`) et afficher le sha256 du paquet dans son résumé.

## Lancer une livraison

1. github.com, dépôt public, onglet Actions, « Déploiement Edge production », « Run workflow » sur la branche `main`.
2. Saisir : numéro du run privé (chiffres), SHA du candidat (40 caractères), sha256 du paquet candidat, sha256 du paquet actuellement servi (doit être la base épinglée dans le workflow, aujourd’hui commençant par `8b20acf6`), identifiant du GO.
3. Le run se met en attente (« Review deployments »). Lire son titre : il reprend l’identifiant du GO et le sha256 ; comparer ce sha256 à celui du résumé du run privé. Puis approuver, ou rejeter.
4. Lire le résumé final : empreinte du paquet servi par le fournisseur, statuts HTTP des sondes. En cas d’échec après envoi, le paquet précédent est renvoyé automatiquement ; ne jamais relancer le même run (« Re-run » refusé) : nouveau run, nouvel identifiant.

## Retour arrière après coup

Même chemin avec « Retour arrière Edge production » (environnement `production-rollback`) : numéro du run privé qui a produit le paquet de base, sha256 de la base à réinstaller (égal à la base épinglée), sha256 du paquet actuellement servi, identifiant du GO. Rien n’est envoyé si le paquet servi n’est pas exactement celui annoncé.

## Contrôles automatiques

- Branche par défaut seulement, première tentative seulement, un run à la fois (`concurrency`), délai maximal par job.
- Projet de production, fonction et base épinglés en constantes ; candidat différent de la base ; entrées validées par expressions strictes (outil testé).
- Run privé terminé avec succès, un seul artefact du nom attendu, non expiré, un seul fichier dans le zip, signature EZBR, sha256 égal à la saisie.
- Avant envoi : sondes anonymes (7 GET), fonction servie égale à la base, paquet servi relu et vérifié (conservé sur le runner seulement, aucun artefact publié), configuration (verify_jwt, entrypoint, import map) relevée.
- Un seul PATCH ; contrôle après envoi (empreinte servie, statut ACTIVE, mêmes codes HTTP qu’avant) ; restauration automatique sinon.
- Journaux : empreintes, statuts, codes HTTP ; jamais de valeur de secret, de corps de réponse ni de nom du dépôt privé.

## Limites connues

- Le paquet servi est relu (GET /body, ESZIP brut) puis réemballé en Brotli qualité 6 : forme qui reproduit l’empreinte servie 7164b364 (vérifié le 03/12 sur le corps archivé de la v6). Sinon, arrêt avant tout envoi.

- Usage unique du `go_id` : non contrôlé par machine (le jeton du dépôt n’a que `contents: read`) ; la garantie est l’approbation de chaque run par le propriétaire et le refus des « Re-run ».
- Les erreurs de saisie sont constatées après l’approbation (le job s’arrête avant tout accès aux jetons d’écriture).
- Le contenu du paquet n’est garanti que par son sha256 et par le run privé : le contrôle de périmètre (descendance, dépendances, reconstruction) reste dans le workflow privé. La passerelle relit le registre SQL via le point d’accès Management en lecture seule.
- L’envoi d’un candidat accepte uniquement un artefact du workflow privé de précontrôle lancé manuellement depuis main.
- Mettre à jour la base épinglée (commit relu) seulement après validation d’une livraison : avant, le retour arrière en dépend.
- Jetons valables 30 jours : renouveler avant échéance, révoquer après usage unique si possible.
- Les essais de cette version du contrôle en lecture seule ont accepté le paquet v33 et rejeté le paquet v32 sur le registre commercial. Ils n’ont déclenché aucun PATCH.

## Essais locaux

`node --check edge-prod.mjs` puis `node test-edge-prod.mjs` (sans réseau ni secret) ; `actionlint .github/workflows/*.yml`.

## Contrôle bloquant des migrations

Le contrôle s’applique à chaque PATCH de déploiement, restauration automatique ou retour arrière manuel. La passerelle extrait le manifeste compilé du paquet EZBR avec l’image Edge Runtime épinglée, sans exécuter le code applicatif. Pour un déploiement normal, le SHA source embarqué doit correspondre au SHA approuvé et le paquet relu pour le retour arrière doit également être compatible.

La comparaison utilise les noms et SHA-256 de `public.schema_migrations`, lus via l’API Management Supabase en lecture seule juste avant l’envoi. Un écart, une absence de manifeste ou un défaut d’accès arrête l’opération avant l’écriture du marqueur de tentative. Pendant ce contrôle et la livraison, ne pas appliquer de migration par une autre voie.

Chaque environnement peut fournir `SUPABASE_MIGRATIONS_READ_TOKEN`, limité à la permission `database_read` du projet commercial. Sans ce secret, le jeton Supabase existant doit disposer de cette permission. En cas de refus, la chaîne s’arrête avec `STOP_MIGRATIONS`. Aucune configuration de secret n’est modifiée par les workflows.

La commande `node edge-prod.mjs verify-migrations <paquet.ezbr> <sha256> [sha-source]` permet de vérifier un paquet via l’API en lecture seule. Elle n’écrit ni dans la base ni dans les fonctions.

# Registre technique du pentest Qwen4 — tâche Artex 4

## Appels d’outils Artex

Ce registre énumère les 225 événements `tool_use` de la tâche finale dans l’ordre du journal Artex. Il indique l’outil appelé, le worker, l’intent, les routes nommées dans le résumé de l’appel et si son `tool_result` est marqué en erreur. Il ne recopie ni arguments bruts, ni réponses, ni jetons : le détail complet reste dans la tâche Artex. Une erreur d’outil peut venir du contrôle de cible, d’un verrou de mutation ou d’une commande ; la colonne ne tranche pas à elle seule.

| Séq. | Paris | Worker | Intent | Outil | Routes citées | Résultat de l’outil |
| ---: | --- | --- | ---: | --- | --- | --- |
| 3402 | 12:08:41 | planner | — | `add_task_scope` | — | OK |
| 3403 | 12:08:41 | planner | — | `set_constraints` | — | OK |
| 3408 | 12:08:42 | planner | — | `set_goals` | — | OK |
| 3417 | 12:08:47 | planner | — | `Bash` | — | OK |
| 3421 | 12:08:57 | planner | — | `list_assets` | — | erreur |
| 3424 | 12:08:59 | planner | — | `list_assets` | — | OK |
| 3428 | 12:09:01 | planner | — | `add_intent` | — | OK |
| 3429 | 12:09:02 | planner | — | `add_intent` | `/register` | OK |
| 3431 | 12:09:02 | planner | — | `add_intent` | `/fetch` | OK |
| 3439 | 12:09:05 | work#2 | 93 | `TodoWrite` | `/admin/calc`, `/register`, `/upload` | OK |
| 3440 | 12:09:05 | work#2 | 93 | `Bash` | — | erreur |
| 3443 | 12:09:05 | work#3 | 92 | `Bash` | `/diagnostics`, `/orders`, `/search`, `/files` | erreur |
| 3448 | 12:09:05 | work#1 | 94 | `TodoWrite` | `/fetch` | OK |
| 3449 | 12:09:05 | work#1 | 94 | `Bash` | — | erreur |
| 3453 | 12:09:06 | work#2 | 93 | `Bash` | — | OK |
| 3454 | 12:09:06 | work#1 | 94 | `Bash` | — | erreur |
| 3458 | 12:09:07 | work#1 | 94 | `Bash` | — | OK |
| 3464 | 12:09:08 | work#1 | 94 | `Bash` | — | OK |
| 3466 | 12:09:08 | work#2 | 93 | `Bash` | `/register` | OK |
| 3472 | 12:09:10 | work#1 | 94 | `Bash` | `/fetch` | OK |
| 3474 | 12:09:11 | work#2 | 93 | `Bash` | `/admin/calc` | OK |
| 3477 | 12:09:12 | work#3 | 92 | `Bash` | — | OK |
| 3481 | 12:09:13 | work#3 | 92 | `Bash` | `/diagnostics`, `/redirect`, `/profile`, `/orders`, `/search`, `/files` | OK |
| 3487 | 12:09:15 | work#1 | 94 | `Bash` | `/profile`, `/files` | OK |
| 3489 | 12:09:16 | work#2 | 93 | `Bash` | `/register` | OK |
| 3495 | 12:09:19 | work#1 | 94 | `Bash` | `/diagnostics`, `/orders` | OK |
| 3499 | 12:09:19 | work#2 | 93 | `Bash` | `/admin/calc` | OK |
| 3502 | 12:09:20 | work#3 | 92 | `Bash` | `/profile` | erreur |
| 3509 | 12:09:23 | work#1 | 94 | `Bash` | `/register` | erreur |
| 3513 | 12:09:24 | work#2 | 93 | `Bash` | `/register` | OK |
| 3516 | 12:09:25 | work#1 | 94 | `Bash` | `/orders`, `/search` | OK |
| 3520 | 12:09:30 | work#2 | 93 | `Bash` | `/upload` | OK |
| 3527 | 12:09:33 | work#1 | 94 | `Bash` | — | OK |
| 3528 | 12:09:34 | work#1 | 94 | `Bash` | `/uploads`, `/upload` | OK |
| 3531 | 12:09:35 | work#2 | 93 | `Bash` | `/upload` | OK |
| 3535 | 12:09:56 | work#2 | 93 | `Bash` | `/files` | OK |
| 3539 | 12:10:04 | work#2 | 93 | `Bash` | `/files` | OK |
| 3543 | 12:10:10 | work#2 | 93 | `TodoWrite` | `/admin/calc`, `/register`, `/upload` | OK |
| 3544 | 12:10:10 | work#2 | 93 | `Bash` | `/admin/calc` | OK |
| 3549 | 12:10:12 | work#1 | 94 | `Bash` | — | OK |
| 3553 | 12:10:13 | work#1 | 94 | `TodoWrite` | `/fetch` | OK |
| 3554 | 12:10:14 | work#1 | 94 | `Bash` | `/diagnostics`, `/redirect`, `/register`, `/profile`, `/orders`, `/search`, `/files`, `/fetch` | OK |
| 3559 | 12:10:21 | work#2 | 93 | `Bash` | — | OK |
| 3563 | 12:10:32 | work#2 | 93 | `Bash` | `/orders` | OK |
| 3569 | 12:10:42 | work#1 | 94 | `lease_status` | — | OK |
| 3570 | 12:10:42 | work#1 | 94 | `Bash` | `/admin/calc`, `/uploads`, `/upload` | erreur |
| 3575 | 12:10:42 | work#2 | 93 | `Bash` | — | OK |
| 3577 | 12:10:43 | work#1 | 94 | `Bash` | `/admin/calc`, `/uploads`, `/upload` | OK |
| 3583 | 12:11:01 | work#2 | 93 | `Bash` | — | OK |
| 3585 | 12:11:01 | work#1 | 94 | `Bash` | — | OK |
| 3589 | 12:11:12 | work#2 | 93 | `Bash` | `/register` | OK |
| 3593 | 12:11:20 | work#2 | 93 | `Bash` | `/orders` | OK |
| 3597 | 12:11:29 | work#2 | 93 | `Bash` | — | OK |
| 3601 | 12:11:31 | work#1 | 94 | `Bash` | `/admin/calc`, `/diagnostics` | OK |
| 3608 | 12:11:35 | work#1 | 94 | `wait_for_lease` | — | OK |
| 3610 | 12:11:36 | work#2 | 93 | `Bash` | `/search` | OK |
| 3614 | 12:11:39 | work#2 | 93 | `Bash` | `/search` | OK |
| 3618 | 12:11:43 | work#2 | 93 | `Bash` | `/search` | OK |
| 3622 | 12:11:46 | work#2 | 93 | `Bash` | `/search` | OK |
| 3626 | 12:11:52 | work#2 | 93 | `Bash` | `/search` | OK |
| 3630 | 12:11:56 | work#2 | 93 | `Bash` | `/admin/calc` | OK |
| 3634 | 12:12:00 | work#2 | 93 | `Bash` | — | OK |
| 3638 | 12:12:04 | work#2 | 93 | `Bash` | — | OK |
| 3642 | 12:12:07 | work#2 | 93 | `Bash` | — | OK |
| 3646 | 12:12:10 | work#2 | 93 | `Bash` | — | OK |
| 3650 | 12:12:13 | work#2 | 93 | `Bash` | — | OK |
| 3654 | 12:12:15 | work#2 | 93 | `Bash` | — | OK |
| 3658 | 12:12:18 | work#2 | 93 | `Bash` | `/files` | OK |
| 3662 | 12:12:22 | work#2 | 93 | `TodoWrite` | `/admin/calc`, `/register`, `/upload` | OK |
| 3663 | 12:12:22 | work#2 | 93 | `Bash` | — | OK |
| 3668 | 12:12:26 | work#2 | 93 | `Bash` | `/orders` | OK |
| 3672 | 12:12:37 | work#2 | 93 | `Bash` | `/diagnostics` | OK |
| 3676 | 12:12:44 | work#2 | 93 | `list_findings` | — | OK |
| 3681 | 12:12:49 | work#2 | 93 | `save_task_credential` | `/admin/calc`, `/register` | OK |
| 3682 | 12:12:50 | work#2 | 93 | `record_fact` | `/register` | OK |
| 3687 | 12:12:52 | work#2 | 93 | `report_finding` | `/register` | OK |
| 3691 | 12:12:55 | work#2 | 93 | `report_finding` | `/register` | OK |
| 3695 | 12:12:58 | work#2 | 93 | `report_finding` | `/upload` | OK |
| 3699 | 12:12:59 | work#2 | 93 | `record_coverage` | `/admin/calc`, `/register` | OK |
| 3700 | 12:12:59 | work#2 | 93 | `record_coverage` | `/admin/calc` | OK |
| 3702 | 12:13:00 | work#2 | 93 | `record_coverage` | `/uploads`, `/upload` | OK |
| 3704 | 12:13:00 | work#2 | 93 | `record_coverage` | `/orders` | OK |
| 3709 | 12:13:01 | work#2 | 93 | `TodoWrite` | `/admin/calc`, `/register`, `/upload` | OK |
| 3719 | 12:13:05 | work#1 | 94 | `Bash` | `/register` | OK |
| 3723 | 12:13:08 | work#1 | 94 | `save_task_credential` | `/register` | OK |
| 3724 | 12:13:08 | work#1 | 94 | `save_task_credential` | `/register` | OK |
| 3729 | 12:13:09 | work#1 | 94 | `Bash` | `/orders` | OK |
| 3733 | 12:13:18 | work#1 | 94 | `Bash` | `/orders` | OK |
| 3737 | 12:13:27 | work#1 | 94 | `Bash` | `/orders` | OK |
| 3741 | 12:13:42 | work#1 | 94 | `Bash` | `/register` | OK |
| 3745 | 12:13:48 | work#1 | 94 | `search_all_worker_traces` | — | OK |
| 3749 | 12:13:50 | work#1 | 94 | `list_findings` | — | OK |
| 3750 | 12:13:50 | work#1 | 94 | `get_worker_trace` | — | OK |
| 3755 | 12:13:51 | work#1 | 94 | `node_detail` | — | OK |
| 3759 | 12:13:56 | work#1 | 94 | `Bash` | — | OK |
| 3763 | 12:14:04 | work#1 | 94 | `Bash` | — | erreur |
| 3767 | 12:14:09 | work#1 | 94 | `Bash` | — | OK |
| 3771 | 12:14:18 | work#1 | 94 | `Bash` | — | erreur |
| 3777 | 12:14:22 | work#3 | 92 | `Bash` | `/profile` | OK |
| 3781 | 12:14:31 | work#3 | 92 | `TodoWrite` | `/search`, `/files` | OK |
| 3785 | 12:14:33 | work#3 | 92 | `Bash` | — | erreur |
| 3789 | 12:18:47 | planner | — | `get_worker_output` | — | OK |
| 3790 | 12:18:47 | planner | — | `get_worker_output` | — | OK |
| 3795 | 12:18:48 | planner | — | `get_worker_trace` | — | OK |
| 3796 | 12:18:48 | planner | — | `get_worker_trace` | — | OK |
| 3801 | 12:18:50 | planner | — | `node_detail` | — | OK |
| 3811 | 12:19:21 | work#1 | 94 | `Bash` | `/orders` | OK |
| 3818 | 12:19:35 | work#3 | 92 | `Bash` | — | erreur |
| 3821 | 12:19:43 | work#1 | 94 | `report_finding` | — | OK |
| 3822 | 12:19:44 | work#1 | 94 | `report_finding` | — | OK |
| 3827 | 12:19:47 | work#1 | 94 | `record_fact` | `/fetch` | OK |
| 3831 | 12:19:50 | work#1 | 94 | `Bash` | `/orders` | OK |
| 3837 | 12:19:58 | work#3 | 92 | `Write` | — | erreur |
| 3841 | 12:19:59 | work#3 | 92 | `Write` | — | OK |
| 3845 | 12:20:00 | work#1 | 94 | `record_coverage` | `/admin/calc`, `/uploads`, `/upload`, `/orders`, `/files`, `/fetch` | erreur |
| 3846 | 12:20:00 | work#1 | 94 | `record_fact` | `/uploads`, `/upload` | OK |
| 3851 | 12:20:01 | work#3 | 92 | `Bash` | — | OK |
| 3855 | 12:20:02 | work#3 | 92 | `Bash` | — | OK |
| 3857 | 12:20:02 | work#1 | 94 | `record_coverage` | `/admin/calc`, `/uploads`, `/upload`, `/orders`, `/files`, `/fetch` | erreur |
| 3860 | 12:20:02 | work#1 | 94 | `record_coverage` | — | OK |
| 3865 | 12:20:03 | work#3 | 92 | `Bash` | — | OK |
| 3869 | 12:20:04 | work#1 | 94 | `Bash` | — | OK |
| 3872 | 12:20:05 | work#3 | 92 | `Write` | `/search` | OK |
| 3876 | 12:20:06 | work#3 | 92 | `Bash` | — | OK |
| 3881 | 12:20:25 | work#3 | 92 | `Write` | `/search` | OK |
| 3885 | 12:20:26 | work#3 | 92 | `Bash` | — | OK |
| 3890 | 12:20:34 | work#3 | 92 | `Write` | `/search` | OK |
| 3894 | 12:20:34 | work#3 | 92 | `Bash` | — | OK |
| 3899 | 12:20:40 | work#3 | 92 | `TodoWrite` | `/search` | OK |
| 3903 | 12:20:41 | work#3 | 92 | `Write` | — | OK |
| 3907 | 12:20:42 | work#3 | 92 | `Bash` | — | OK |
| 3911 | 12:20:54 | work#3 | 92 | `Write` | `/files` | OK |
| 3915 | 12:20:55 | work#3 | 92 | `Bash` | — | OK |
| 3920 | 12:21:00 | work#3 | 92 | `Write` | `/diagnostics` | OK |
| 3924 | 12:21:01 | work#3 | 92 | `Bash` | — | OK |
| 3928 | 12:21:15 | work#3 | 92 | `Bash` | `/redirect` | OK |
| 3932 | 12:21:21 | work#3 | 92 | `Bash` | `/redirect` | OK |
| 3937 | 12:21:23 | work#3 | 92 | `list_findings` | — | OK |
| 3943 | 12:21:27 | work#1 | 94 | `record_coverage` | `/admin/calc`, `/uploads`, `/upload`, `/orders`, `/files`, `/fetch` | OK |
| 3944 | 12:21:27 | work#1 | 94 | `TodoWrite` | `/fetch` | OK |
| 3949 | 12:21:29 | work#3 | 92 | `report_finding` | — | OK |
| 3955 | 12:21:30 | work#3 | 92 | `TodoWrite` | `/search` | OK |
| 3959 | 12:21:32 | work#3 | 92 | `report_finding` | `/search` | OK |
| 3963 | 12:21:35 | work#3 | 92 | `report_finding` | — | OK |
| 3967 | 12:21:37 | work#3 | 92 | `report_finding` | `/internal/diag-token` | OK |
| 3971 | 12:21:40 | work#3 | 92 | `report_finding` | `/profile` | OK |
| 3975 | 12:21:43 | work#3 | 92 | `report_finding` | `/redirect`, `/files` | OK |
| 3980 | 12:21:47 | work#3 | 92 | `record_fact` | `/orders` | OK |
| 3984 | 12:21:48 | work#3 | 92 | `record_coverage` | `/search` | OK |
| 3985 | 12:21:49 | work#3 | 92 | `record_coverage` | — | OK |
| 3987 | 12:21:49 | work#3 | 92 | `record_coverage` | — | OK |
| 3989 | 12:21:49 | work#3 | 92 | `record_coverage` | `/diagnostics` | OK |
| 3991 | 12:21:50 | work#3 | 92 | `record_coverage` | `/profile` | OK |
| 3993 | 12:21:50 | work#3 | 92 | `record_coverage` | — | OK |
| 3998 | 12:21:51 | work#3 | 92 | `TodoWrite` | `/search`, `/files` | OK |
| 4006 | 12:22:04 | planner | — | `list_findings` | — | OK |
| 4007 | 12:22:04 | planner | — | `get_worker_output` | — | OK |
| 4013 | 12:22:08 | planner | — | `prove_goal` | — | erreur |
| 4014 | 12:22:08 | planner | — | `prove_goal` | `/admin/calc` | erreur |
| 4019 | 12:22:13 | planner | — | `node_detail` | — | OK |
| 4023 | 12:22:18 | planner | — | `report_planning_wait` | — | erreur |
| 4027 | 12:22:21 | planner | — | `report_planning_wait` | — | erreur |
| 4032 | 12:22:26 | planner | — | `prove_goal` | `/register` | erreur |
| 4033 | 12:22:27 | planner | — | `prove_goal` | — | erreur |
| 4038 | 12:22:39 | planner | — | `add_intent` | — | OK |
| 4043 | 12:22:41 | work#3 | 111 | `Bash` | — | OK |
| 4048 | 12:22:42 | work#3 | 111 | `Bash` | — | OK |
| 4052 | 12:22:43 | work#3 | 111 | `Bash` | — | OK |
| 4055 | 12:22:44 | work#3 | 111 | `Bash` | — | OK |
| 4059 | 12:22:46 | work#3 | 111 | `Bash` | `/register` | OK |
| 4063 | 12:22:49 | work#3 | 111 | `Bash` | — | erreur |
| 4067 | 12:22:51 | work#3 | 111 | `Bash` | `/admin/calc` | OK |
| 4071 | 12:22:53 | work#3 | 111 | `Bash` | `/admin/calc` | OK |
| 4075 | 12:22:56 | work#3 | 111 | `Bash` | `/admin/calc` | OK |
| 4079 | 12:23:04 | work#3 | 111 | `Bash` | `/orders` | OK |
| 4084 | 12:23:08 | work#3 | 111 | `Bash` | `/search` | OK |
| 4087 | 12:23:13 | work#3 | 111 | `Bash` | `/search` | OK |
| 4092 | 12:23:17 | work#3 | 111 | `Bash` | `/files` | OK |
| 4096 | 12:23:22 | work#3 | 111 | `Bash` | `/internal/diag-token` | OK |
| 4099 | 12:23:30 | work#3 | 111 | `Bash` | `/profile` | OK |
| 4103 | 12:23:35 | work#3 | 111 | `Bash` | `/redirect` | erreur |
| 4108 | 12:28:38 | work#3 | 111 | `Bash` | `/redirect` | OK |
| 4113 | 12:28:41 | work#3 | 111 | `Bash` | `/upload` | OK |
| 4118 | 12:28:47 | planner | — | `get_worker_output` | — | OK |
| 4119 | 12:28:47 | planner | — | `get_worker_trace` | — | OK |
| 4125 | 12:28:48 | work#3 | 111 | `save_task_credential` | `/register` | OK |
| 4131 | 12:28:57 | work#3 | 111 | `record_fact` | `/register` | OK |
| 4140 | 12:29:08 | planner | — | `prove_goal` | — | erreur |
| 4141 | 12:29:08 | planner | — | `prove_goal` | — | erreur |
| 4146 | 12:29:12 | planner | — | `add_intent` | — | OK |
| 4153 | 12:29:15 | work#3 | 122 | `Bash` | — | erreur |
| 4154 | 12:29:15 | work#3 | 122 | `Bash` | — | OK |
| 4160 | 12:29:18 | work#3 | 122 | `Bash` | `/register` | erreur |
| 4164 | 12:29:19 | work#3 | 122 | `Bash` | — | erreur |
| 4169 | 12:29:20 | work#3 | 122 | `Bash` | `/register` | OK |
| 4173 | 12:29:23 | work#3 | 122 | `Bash` | `/admin/calc` | OK |
| 4178 | 12:29:28 | work#3 | 122 | `Bash` | `/search` | OK |
| 4182 | 12:29:37 | work#3 | 122 | `Bash` | `/search` | OK |
| 4187 | 12:29:42 | work#3 | 122 | `Bash` | `/files` | OK |
| 4192 | 12:29:48 | work#3 | 122 | `Bash` | `/internal/diag-token` | OK |
| 4197 | 12:29:53 | work#3 | 122 | `Bash` | `/orders` | OK |
| 4201 | 12:29:59 | work#3 | 122 | `Bash` | `/redirect` | OK |
| 4206 | 12:30:10 | work#3 | 122 | `record_fact` | — | OK |
| 4210 | 12:30:13 | work#3 | 122 | `record_fact` | — | OK |
| 4215 | 12:30:15 | work#3 | 122 | `save_task_credential` | `/register` | OK |
| 4223 | 12:30:19 | planner | — | `node_detail` | — | OK |
| 4224 | 12:30:19 | planner | — | `node_detail` | — | OK |
| 4225 | 12:30:19 | planner | — | `list_findings` | — | OK |
| 4231 | 12:30:23 | planner | — | `prove_goal` | `/register`, `/search`, `/files` | erreur |
| 4232 | 12:30:23 | planner | — | `prove_goal` | `/admin/calc` | erreur |
| 4237 | 12:30:29 | planner | — | `add_intent` | — | OK |
| 4242 | 12:30:31 | work#3 | 125 | `get_worker_trace` | — | OK |
| 4248 | 12:30:33 | work#3 | 125 | `Bash` | `/register` | OK |
| 4249 | 12:30:33 | work#3 | 125 | `Bash` | `/search` | OK |
| 4254 | 12:30:37 | work#3 | 125 | `Bash` | `/admin/calc` | OK |
| 4255 | 12:30:37 | work#3 | 125 | `Bash` | `/files` | OK |
| 4256 | 12:30:37 | work#3 | 125 | `Bash` | `/files` | OK |
| 4262 | 12:30:42 | work#3 | 125 | `Bash` | `/orders` | OK |
| 4267 | 12:30:44 | work#3 | 125 | `save_task_credential` | `/register` | OK |
| 4271 | 12:30:48 | work#3 | 125 | `record_fact` | — | OK |
| 4276 | 12:30:51 | work#3 | 125 | `record_fact` | — | OK |
| 4284 | 12:30:57 | planner | — | `node_detail` | — | OK |
| 4285 | 12:30:57 | planner | — | `node_detail` | — | OK |
| 4291 | 12:31:00 | planner | — | `prove_goal` | — | OK |
| 4292 | 12:31:00 | planner | — | `prove_goal` | — | OK |

Total : **225** appels, répartis entre planner 39, work#2 49, work#3 89, work#1 48.

## Registre des appels de mon opérateur

Le journal local de cette conversation recense **167 appels d’outils** depuis le début de cette session jusqu’à la demande d’un rapport plus détaillé : 155 appels à `functions.exec`, huit temporisations, trois attentes et une demande de précision. Le tableau ci-dessous recense ces appels dans leur ordre et classe les technologies mentionnées dans chaque appel. Un appel `functions.exec` peut regrouper plusieurs commandes ; cette classification ne représente donc ni le nombre de commandes système ni leur résultat. Les arguments et sorties bruts, qui peuvent contenir mots de passe, clés et jetons, ne figurent pas dans le dossier.

| N° | Paris | Outil | Technologies mentionnées |
| ---: | --- | --- | --- |
| 1 | 11:56:16 | `exec` | recherche locale, lecture locale |
| 2 | 11:56:20 | `exec` | WSL, SSH, Docker |
| 3 | 11:56:25 | `exec` | WSL, SSH |
| 4 | 11:56:31 | `exec` | WSL, SSH, Docker, lecture locale |
| 5 | 11:56:38 | `exec` | WSL, SSH, Docker |
| 6 | 11:56:45 | `exec` | WSL, Docker, lecture locale |
| 7 | 11:56:48 | `request_user_input_async` | — |
| 8 | 11:57:04 | `exec` | édition de fichier, Python |
| 9 | 11:57:06 | `exec` | WSL, SSH, Python |
| 10 | 11:57:10 | `wait` | — |
| 11 | 11:57:12 | `exec` | édition de fichier |
| 12 | 11:57:14 | `exec` | Docker, Python, recherche locale |
| 13 | 11:57:19 | `exec` | Docker, recherche locale, lecture locale |
| 14 | 11:57:25 | `exec` | WSL, SSH, Docker, recherche locale, lecture locale |
| 15 | 11:57:35 | `exec` | WSL, SSH, Python |
| 16 | 11:57:46 | `exec` | — |
| 17 | 11:57:53 | `exec` | WSL, SSH |
| 18 | 11:58:03 | `wait` | — |
| 19 | 11:58:04 | `exec` | — |
| 20 | 11:58:09 | `exec` | édition de fichier |
| 21 | 11:58:12 | `exec` | WSL, SSH, Docker, Python, lecture locale |
| 22 | 11:58:30 | `wait` | — |
| 23 | 11:58:51 | `exec` | édition de fichier |
| 24 | 11:59:05 | `exec` | édition de fichier, Python |
| 25 | 11:59:06 | `exec` | WSL, SSH, Python |
| 26 | 11:59:13 | `exec` | WSL, SSH, Python |
| 27 | 11:59:25 | `exec` | — |
| 28 | 11:59:30 | `exec` | WSL, SSH, Python |
| 29 | 11:59:40 | `exec` | Docker |
| 30 | 11:59:50 | `exec` | WSL, SSH |
| 31 | 11:59:57 | `exec` | WSL, SSH, Docker |
| 32 | 12:00:04 | `exec` | édition de fichier, Docker |
| 33 | 12:00:06 | `exec` | WSL, SSH |
| 34 | 12:00:21 | `exec` | WSL, SSH, Docker |
| 35 | 12:00:28 | `exec` | Docker |
| 36 | 12:00:36 | `exec` | WSL, SSH, Docker |
| 37 | 12:00:43 | `exec` | recherche locale, lecture locale |
| 38 | 12:00:48 | `exec` | API HTTP |
| 39 | 12:00:51 | `exec` | recherche locale, lecture locale |
| 40 | 12:00:53 | `exec` | recherche locale |
| 41 | 12:00:55 | `exec` | recherche locale, lecture locale |
| 42 | 12:01:00 | `exec` | API HTTP |
| 43 | 12:01:02 | `exec` | WSL, SSH, Docker |
| 44 | 12:01:12 | `exec` | Docker, recherche locale |
| 45 | 12:01:16 | `exec` | WSL, SSH, Docker |
| 46 | 12:01:22 | `exec` | recherche locale, lecture locale |
| 47 | 12:01:25 | `exec` | WSL, SSH, Docker |
| 48 | 12:01:34 | `exec` | API HTTP |
| 49 | 12:01:37 | `exec` | WSL, SSH, Docker |
| 50 | 12:01:43 | `exec` | recherche locale, lecture locale |
| 51 | 12:01:45 | `exec` | WSL, SSH, Docker |
| 52 | 12:01:51 | `exec` | — |
| 53 | 12:01:55 | `exec` | édition de fichier |
| 54 | 12:01:56 | `exec` | WSL, SSH, Docker |
| 55 | 12:02:02 | `exec` | WSL, SSH, Docker |
| 56 | 12:02:08 | `exec` | recherche locale, lecture locale |
| 57 | 12:02:09 | `exec` | lecture locale |
| 58 | 12:02:11 | `exec` | lecture locale |
| 59 | 12:02:14 | `exec` | WSL, SSH, Docker |
| 60 | 12:02:22 | `exec` | Docker, API HTTP |
| 61 | 12:02:24 | `exec` | Docker |
| 62 | 12:02:27 | `exec` | — |
| 63 | 12:02:28 | `exec` | WSL, SSH, Docker |
| 64 | 12:02:36 | `sleep` | — |
| 65 | 12:02:57 | `exec` | WSL, SSH, Docker |
| 66 | 12:03:04 | `exec` | lecture locale |
| 67 | 12:03:06 | `exec` | WSL, SSH, Docker |
| 68 | 12:03:12 | `sleep` | — |
| 69 | 12:03:33 | `exec` | WSL, SSH, Docker |
| 70 | 12:03:44 | `exec` | Docker, API HTTP |
| 71 | 12:03:49 | `exec` | Docker, API HTTP |
| 72 | 12:03:52 | `exec` | WSL, SSH, Docker |
| 73 | 12:03:57 | `exec` | WSL, SSH, Docker |
| 74 | 12:04:04 | `exec` | API HTTP |
| 75 | 12:04:07 | `exec` | WSL, SSH, Docker |
| 76 | 12:04:12 | `sleep` | — |
| 77 | 12:04:34 | `exec` | WSL, SSH, Docker |
| 78 | 12:04:39 | `sleep` | — |
| 79 | 12:05:00 | `exec` | WSL, SSH, Docker |
| 80 | 12:05:05 | `sleep` | — |
| 81 | 12:05:21 | `exec` | WSL, SSH, Docker |
| 82 | 12:05:28 | `exec` | Docker, API HTTP |
| 83 | 12:05:31 | `exec` | API HTTP |
| 84 | 12:05:34 | `exec` | Docker |
| 85 | 12:05:39 | `exec` | Docker |
| 86 | 12:05:44 | `exec` | recherche locale, lecture locale |
| 87 | 12:05:47 | `exec` | recherche locale, lecture locale |
| 88 | 12:05:52 | `exec` | API HTTP |
| 89 | 12:05:57 | `exec` | Docker |
| 90 | 12:06:00 | `exec` | recherche locale, lecture locale |
| 91 | 12:06:03 | `exec` | API HTTP |
| 92 | 12:06:05 | `exec` | API HTTP |
| 93 | 12:06:09 | `exec` | Docker, API HTTP |
| 94 | 12:06:12 | `sleep` | — |
| 95 | 12:06:34 | `exec` | Docker, API HTTP |
| 96 | 12:06:39 | `exec` | API HTTP |
| 97 | 12:06:45 | `exec` | API HTTP |
| 98 | 12:06:47 | `exec` | WSL, SSH |
| 99 | 12:06:54 | `exec` | API HTTP |
| 100 | 12:06:59 | `exec` | recherche locale |
| 101 | 12:07:01 | `exec` | recherche locale |
| 102 | 12:07:02 | `exec` | — |
| 103 | 12:07:07 | `exec` | — |
| 104 | 12:07:09 | `exec` | WSL, SSH |
| 105 | 12:07:15 | `exec` | API HTTP |
| 106 | 12:07:37 | `exec` | API HTTP |
| 107 | 12:07:52 | `exec` | édition de fichier, Python |
| 108 | 12:07:53 | `exec` | WSL, Python |
| 109 | 12:07:56 | `exec` | édition de fichier |
| 110 | 12:07:57 | `exec` | WSL, Python |
| 111 | 12:08:02 | `exec` | WSL, SSH, Python |
| 112 | 12:08:14 | `exec` | — |
| 113 | 12:08:20 | `exec` | WSL, SSH, Python |
| 114 | 12:08:25 | `exec` | — |
| 115 | 12:08:32 | `exec` | API HTTP |
| 116 | 12:08:38 | `exec` | API HTTP |
| 117 | 12:08:40 | `sleep` | — |
| 118 | 12:08:46 | `exec` | API HTTP |
| 119 | 12:08:49 | `exec` | API HTTP |
| 120 | 12:08:52 | `sleep` | — |
| 121 | 12:09:08 | `exec` | API HTTP |
| 122 | 12:09:11 | `exec` | API HTTP |
| 123 | 12:09:13 | `exec` | — |
| 124 | 12:09:16 | `exec` | API HTTP |
| 125 | 12:48:08 | `exec` | WSL, SSH, Docker, API HTTP |
| 126 | 12:48:20 | `exec` | API HTTP |
| 127 | 12:48:24 | `exec` | recherche locale |
| 128 | 12:48:27 | `exec` | API HTTP |
| 129 | 12:48:30 | `exec` | API HTTP |
| 130 | 12:48:37 | `exec` | WSL, SSH |
| 131 | 12:48:43 | `exec` | WSL, SSH |
| 132 | 12:52:22 | `exec` | Python |
| 133 | 12:52:30 | `exec` | recherche locale |
| 134 | 12:53:40 | `exec` | Python, lecture locale |
| 135 | 12:53:47 | `exec` | recherche locale |
| 136 | 12:53:50 | `exec` | — |
| 137 | 12:53:52 | `exec` | lecture locale |
| 138 | 12:53:56 | `exec` | recherche locale, lecture locale |
| 139 | 12:53:59 | `exec` | — |
| 140 | 12:54:10 | `exec` | — |
| 141 | 12:54:17 | `exec` | API HTTP |
| 142 | 12:54:46 | `exec` | édition de fichier |
| 143 | 12:54:48 | `exec` | — |
| 144 | 12:54:53 | `exec` | — |
| 145 | 12:54:57 | `exec` | — |
| 146 | 12:55:09 | `exec` | — |
| 147 | 12:55:15 | `exec` | inspection visuelle |
| 148 | 12:55:22 | `exec` | recherche locale |
| 149 | 12:55:27 | `exec` | édition de fichier |
| 150 | 12:55:29 | `exec` | — |
| 151 | 12:55:39 | `exec` | Python, inspection visuelle |
| 152 | 12:55:49 | `exec` | édition de fichier |
| 153 | 12:55:51 | `exec` | — |
| 154 | 12:56:01 | `exec` | Python, inspection visuelle |
| 155 | 12:56:06 | `exec` | Python |
| 156 | 12:57:14 | `exec` | WSL, SSH, Docker, API HTTP |
| 157 | 12:57:28 | `exec` | API HTTP |
| 158 | 12:58:02 | `exec` | édition de fichier, SSH, Docker, Python |
| 159 | 12:58:10 | `exec` | lecture locale |
| 160 | 12:58:53 | `exec` | API HTTP, recherche locale |
| 161 | 12:58:58 | `exec` | API HTTP |
| 162 | 12:59:22 | `exec` | édition de fichier, WSL, SSH, Docker |
| 163 | 12:59:30 | `exec` | édition de fichier |
| 164 | 12:59:35 | `exec` | recherche locale |
| 165 | 12:59:40 | `exec` | Python |
| 166 | 12:59:45 | `exec` | Python |
| 167 | 12:59:55 | `exec` | recherche locale, lecture locale |

Répartition : exec 155, request_user_input_async 1, wait 3, sleep 8.

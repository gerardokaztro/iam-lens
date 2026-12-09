# Reporte de generación de patrones de escalación

Generado por `scripts/build-data.py privesc`. Lista todo lo que NO entró como patrón propio y por qué.

## Criterios de inclusión (aplican a las tres fuentes)

1. Un patrón se identifica por su conjunto exacto de permisos requeridos (sin distinguir mayúsculas). Cada camino exige TODOS sus permisos.
2. La base son los caminos completos de pathfinding.cloud, que declara permisos requeridos y categoría por camino.
3. cloud-audit y Pacu se asocian a un patrón cuando su conjunto coincide exacto. Si exigen MÁS permisos que un camino ya presente, se pliegan (variante más exigente: si dispara la variante, ya dispara el camino). Si exigen MENOS que pathfinding.cloud, no se usan (dispararían de más).
4. Una entrada de una sola fuente, sin segunda fuente que coincida ni relación con un camino de pathfinding.cloud, queda EXCLUIDA por falta de corroboración. Para incluirla, se agrega a `scripts/data/own-patterns.json`; sus fuentes se asocian solas.
5. Exclusiones por criterio técnico: `scripts/data/curation.json`, cada una con su motivo y evidencia.
6. Severidad: solo la que una fuente define para ese conjunto exacto (hoy solo cloud-audit). Sin dato, el patrón queda `sin severidad`. Los patrones propios usan la de cloud-audit cuando existe; `passrole` y los 5 avisos de media ruta no tienen fuente que los clasifique.
7. Los 4 métodos `AssumeRole:*` de cloud-audit y `sts-001` de pathfinding.cloud necesitan el grafo de confianza de toda la cuenta y no se pueden evaluar desde una política pegada.

## Resumen

- Patrones en el dataset: 68 (14 propios conservados + 54 nuevos de fuentes)
- pathfinding.cloud: citada por 67 patrones; catálogo leído: 91 entradas; commit `b3f449e50cb7f06a881a4703237d4ce7be627683` (2026-11-16); Apache-2.0
- cloud-audit: citada por 26 patrones; catálogo leído: 60 entradas; commit `0207aa0a82bf217e3fe68fc5ebb69625d304032c` (2026-09-08); MIT
- Pacu (iam__privesc_scan): citada por 17 patrones; catálogo leído: 26 entradas; commit `7dd34aa0856b2a964763a70be9dc9d78abc08a81` (2026-11-19); BSD-3-Clause

## Excluidas explícitamente (curation.json)

- `pf:sts-001` (sts:AssumeRole): Depende por completo de la trust policy del rol destino (la propia fuente lo llama confianza bidireccional). No se puede evaluar desde una política de identidad pegada.
- `ca:SSM:GetParameter` (SSM:GetParameter): Lectura de datos (parámetros), no un camino de escalación definido por permisos IAM. Clasificarlo como escalación sería inexacto.
- `pacu:CodeStarCreateProjectFromTemplate` (CodeStarCreateProjectFromTemplate): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).
- `pacu:CodeStarCreateProjectThenAssociateTeamMember` (CodeStarCreateProjectThenAssociateTeamMember): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).
- `pacu:PassExistingRoleToNewCodeStarProject` (PassExistingRoleToNewCodeStarProject): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).

## Plegadas: variantes más exigentes de un camino completo ya presente (no se duplican)

Si dispara la variante, ya dispara el camino completo más chico. Entradas: 36

- `ca:AttachRolePolicy` (AttachRolePolicy) -> attachpolicy
- `ca:CodeBuild:UpdateProject` (CodeBuild:UpdateProject) -> codebuild-002
- `ca:PassRole+CloudFormation:UpdateStack` (PassRole+CloudFormation:UpdateStack) -> cloudformation-002
- `ca:PassRole+CodeBuild:CreateProject` (PassRole+CodeBuild:CreateProject) -> codebuild-002
- `ca:PassRole+ECS` (PassRole+ECS) -> ecs-008
- `ca:PutRolePolicy` (PutRolePolicy) -> putinlinepolicy
- `ca:UpdateAssumeRolePolicy` (UpdateAssumeRolePolicy) -> updateassumerolepolicy
- `pacu:AttachRolePolicy` (AttachRolePolicy) -> attachpolicy
- `pacu:PassExistingRoleToNewGlueDevEndpoint` (PassExistingRoleToNewGlueDevEndpoint) -> glue-001
- `pacu:PassExistingRoleToNewLambdaThenTriggerWithNewDynamo` (PassExistingRoleToNewLambdaThenTriggerWithNewDynamo) -> lambda-002
- `pacu:PutRolePolicy` (PutRolePolicy) -> putinlinepolicy
- `pacu:UpdateRolePolicyToAssumeIt` (UpdateRolePolicyToAssumeIt) -> updateassumerolepolicy
- `pf:batch-001` (iam:PassRole + batch:RegisterJobDefinition + batch:SubmitJob) -> batch-002
- `pf:batch-003` (iam:PassRole + batch:CreateComputeEnvironment + batch:CreateJobQueue + batch:RegisterJobDefinition + batch:SubmitJob) -> batch-002
- `pf:bedrock-001` (iam:PassRole + bedrock-agentcore:CreateCodeInterpreter + bedrock-agentcore:StartCodeInterpreterSession + bedrock-agentcore:InvokeCodeInterpreter) -> bedrock-002
- `pf:bedrock-003` (iam:PassRole + bedrock-agentcore:CreateAgentRuntime + bedrock-agentcore:CreateAgentRuntimeEndpoint + bedrock-agentcore:CreateWorkloadIdentity + bedrock-agentcore:InvokeAgentRuntimeCommand) -> bedrock-004
- `pf:bedrock-005` (iam:PassRole + bedrock-agentcore:CreateHarness + bedrock-agentcore:CreateAgentRuntime + bedrock-agentcore:CreateAgentRuntimeEndpoint + bedrock-agentcore:CreateWorkloadIdentity + bedrock-agentcore:GetAgentRuntime + bedrock-agentcore:GetHarness + bedrock-agentcore:InvokeAgentRuntimeCommand) -> bedrock-004
- `pf:bedrock-006` (iam:PassRole + bedrock-agentcore:CreateBrowser + bedrock-agentcore:StartBrowserSession + bedrock-agentcore:ConnectBrowserAutomationStream) -> bedrock-007
- `pf:codebuild-001` (iam:PassRole + codebuild:CreateProject + codebuild:StartBuild) -> codebuild-002
- `pf:codebuild-004` (iam:PassRole + codebuild:CreateProject + codebuild:StartBuildBatch) -> codebuild-003
- `pf:ecs-001` (iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:CreateService) -> ecs-003
- `pf:ecs-002` (iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:RunTask) -> ecs-008
- `pf:ecs-004` (iam:PassRole + ecs:RegisterTaskDefinition + ecs:RunTask) -> ecs-008
- `pf:ecs-005` (iam:PassRole + ecs:RegisterTaskDefinition + ecs:StartTask) -> ecs-009
- `pf:ecs-007` (iam:PassRole + ecs:StartTask + ecs:RegisterContainerInstance) -> ecs-009
- `pf:iam-003` (iam:CreateAccessKey + iam:DeleteAccessKey) -> createaccesskey
- `pf:iam-014` (iam:AttachRolePolicy + sts:AssumeRole) -> attachpolicy
- `pf:iam-015` (iam:AttachUserPolicy + iam:CreateAccessKey) -> attachpolicy, createaccesskey
- `pf:iam-016` (iam:CreatePolicyVersion + sts:AssumeRole) -> createpolicyversion
- `pf:iam-017` (iam:PutRolePolicy + sts:AssumeRole) -> putinlinepolicy
- `pf:iam-018` (iam:PutUserPolicy + iam:CreateAccessKey) -> createaccesskey, putinlinepolicy
- `pf:iam-019` (iam:AttachRolePolicy + iam:UpdateAssumeRolePolicy) -> attachpolicy, updateassumerolepolicy
- `pf:iam-020` (iam:CreatePolicyVersion + iam:UpdateAssumeRolePolicy) -> createpolicyversion, updateassumerolepolicy
- `pf:iam-021` (iam:PutRolePolicy + iam:UpdateAssumeRolePolicy) -> putinlinepolicy, updateassumerolepolicy
- `pf:lambda-004` (lambda:UpdateFunctionCode + lambda:InvokeFunction) -> lambda-003
- `pf:lambda-005` (lambda:UpdateFunctionCode + lambda:AddPermission) -> lambda-003

## No usadas: conjunto incompleto frente a pathfinding.cloud

La fuente exige MENOS permisos que pathfinding.cloud para esa técnica. Usarla dispararía de más; se mantiene el conjunto de pathfinding.cloud.

- `ca:EC2InstanceConnect:SendSSHPublicKey` (EC2InstanceConnect:SendSSHPublicKey) es parte de: ec2instanceconnect-003
- `ca:Lambda:AddPermission` (Lambda:AddPermission) es parte de: lambda-005, lambda-006
- `ca:PassRole+DataPipeline` (PassRole+DataPipeline) es parte de: datapipeline-001
- `ca:PassRole+ECS:RegisterTaskDefinition` (PassRole+ECS:RegisterTaskDefinition) es parte de: ecs-001, ecs-002, ecs-003, ecs-004, ecs-005
- `ca:PassRole+Glue:CreateJob` (PassRole+Glue:CreateJob) es parte de: glue-003, glue-004
- `ca:PassRole+Glue:CreateSession` (PassRole+Glue:CreateSession) es parte de: glue-007
- `ca:PassRole+Glue:UpdateJob` (PassRole+Glue:UpdateJob) es parte de: glue-005, glue-006
- `ca:PassRole+StepFunctions:CreateStateMachine` (PassRole+StepFunctions:CreateStateMachine) es parte de: stepfunctions-001
- `pacu:PassExistingRoleToNewDataPipeline` (PassExistingRoleToNewDataPipeline) es parte de: datapipeline-001

## Una sola fuente, sin relación con pathfinding.cloud

- `ca:CreateServiceLinkedRole` (CreateServiceLinkedRole): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Create service-linked role with service-managed admin policies».
- `ca:DeactivateMFADevice` (DeactivateMFADevice): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Remove MFA from user, bypass MFA-required policies».
- `ca:DeleteRolePermissionsBoundary` (DeleteRolePermissionsBoundary): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría permission_boundary, «Remove permission boundary defense on a role».
- `ca:DeleteRolePolicy` (DeleteRolePolicy): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Remove blocking inline policy on assumable role».
- `ca:DeleteUserPermissionsBoundary` (DeleteUserPermissionsBoundary): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría permission_boundary, «Remove permission boundary defense on a user».
- `ca:DeleteUserPolicy` (DeleteUserPolicy): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Remove blocking inline policy on a user (deny removal)».
- `ca:DeleteVirtualMFADevice` (DeleteVirtualMFADevice): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Delete virtual MFA device, bypass MFA-required policies».
- `ca:DetachRolePolicy` (DetachRolePolicy): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Detach blocking managed policy from assumable role».
- `ca:DetachUserPolicy` (DetachUserPolicy): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Detach blocking managed policy from a user (deny removal)».
- `ca:InstanceProfileRoleSwap` (InstanceProfileRoleSwap): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría passrole_service, «Swap role on existing instance profile to gain privileged role».
- `ca:Lambda:AddLayerVersionPermission` (Lambda:AddLayerVersionPermission): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría resource_policy_abuse, «Share malicious Lambda layer used by privileged functions».
- `ca:PassRole+Bedrock:CreateAgent` (PassRole+Bedrock:CreateAgent): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría passrole_service, «Admin via Bedrock agent invoking AWS APIs with privileged role».
- `ca:PassRole+EC2:AssociateInstanceProfile` (PassRole+EC2:AssociateInstanceProfile): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Attach privileged instance profile to running EC2 instance».
- `ca:PassRole+EC2:ReplaceInstanceProfileAssociation` (PassRole+EC2:ReplaceInstanceProfileAssociation): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Replace instance profile on running EC2 with privileged role».
- `ca:PassRole+ECS:UpdateService` (PassRole+ECS:UpdateService): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Replace task definition on running ECS service with privileged role».
- `ca:PutRolePermissionsBoundary` (PutRolePermissionsBoundary): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría permission_boundary, «Replace permission boundary with permissive one».
- `ca:PutUserPermissionsBoundary` (PutUserPermissionsBoundary): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría permission_boundary, «Replace permission boundary with permissive one».
- `ca:UpdateAccessKey` (UpdateAccessKey): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Re-enable disabled access key for another user».
- `ca:UpdateFunctionConfiguration` (UpdateFunctionConfiguration): EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría lambda_code_mod, «Layer injection to hijack Lambda execution».

## Diferencias de severidad: patrón propio vs cloud-audit (no se pisa la del usuario)

- ninguna

## Patrones propios sin fuente con ese conjunto exacto

- ninguno

## Patrones sin severidad (`na`)

Ninguna fuente define severidad para ese conjunto exacto de permisos.

- `batch-002`: Recurso existente: batch:SubmitJob
- `bedrock-002`: Recurso existente (bedrock-002)
- `bedrock-004`: Recurso existente: bedrock-agentcore:InvokeAgentRuntimeCommand
- `bedrock-007`: Recurso existente (bedrock-007)
- `braket-001`: Servicio + PassRole: iam:PassRole + braket:CreateJob
- `cloudformation-002`: Recurso existente: cloudformation:UpdateStack
- `cloudformation-003`: Servicio + PassRole (cloudformation-003)
- `cloudformation-004`: Servicio + PassRole: iam:PassRole + cloudformation:UpdateStackSet
- `cloudformation-005`: Servicio + PassRole: cloudformation:CreateChangeSet + cloudformation:ExecuteChangeSet
- `codebuild-002`: Recurso existente: codebuild:StartBuild
- `codebuild-003`: Recurso existente: codebuild:StartBuildBatch
- `codedeploy-001`: Recurso existente (codedeploy-001)
- `cognitoidentity-001`: Servicio + PassRole: iam:PassRole + cognito-identity:SetIdentityPoolRoles
- `datapipeline-001`: Servicio + PassRole (datapipeline-001)
- `ec2-002`: Recurso existente: ec2:ModifyInstanceAttribute + ec2:StopInstances + ec2:StartInstances
- `ec2-003`: Servicio + PassRole: iam:PassRole + ec2:RequestSpotInstances
- `ec2-005`: Recurso existente: ec2:CreateLaunchTemplateVersion + ec2:ModifyLaunchTemplate
- `ec2instanceconnect-003`: Recurso existente: ec2-instance-connect:SendSSHPublicKey + ec2:DescribeInstances
- `ecs-003`: Servicio + PassRole: iam:PassRole + ecs:RegisterTaskDefinition + ecs:CreateService
- `ecs-006`: Recurso existente: ecs:ExecuteCommand + ecs:DescribeTasks
- `ecs-008`: Servicio + PassRole: iam:PassRole + ecs:RunTask
- `ecs-009`: Servicio + PassRole: iam:PassRole + ecs:StartTask
- `emr-001`: Servicio + PassRole: iam:PassRole + elasticmapreduce:RunJobFlow
- `emrserverless-001`: Servicio + PassRole: iam:PassRole + emr-serverless:CreateApplication + emr-serverless:StartJobRun
- `gamelift-001`: Servicio + PassRole (gamelift-001)
- `glue-003`: Servicio + PassRole: iam:PassRole + glue:CreateJob + glue:StartJobRun
- `glue-004`: Servicio + PassRole: iam:PassRole + glue:CreateJob + glue:CreateTrigger
- `glue-005`: Servicio + PassRole: iam:PassRole + glue:UpdateJob + glue:StartJobRun
- `glue-006`: Servicio + PassRole: iam:PassRole + glue:UpdateJob + glue:CreateTrigger
- `glue-007`: Servicio + PassRole: iam:PassRole + glue:CreateSession + glue:RunStatement
- `imagebuilder-001`: Servicio + PassRole (imagebuilder-001)
- `kinesisanalytics-001`: Servicio + PassRole (kinesisanalytics-001)
- `lambda-006`: Servicio + PassRole: iam:PassRole + lambda:CreateFunction + lambda:AddPermission
- `omics-001`: Servicio + PassRole: iam:PassRole + omics:CreateWorkflow + omics:StartRun + s3:GetObject
- `sagemaker-005`: Recurso existente (sagemaker-005)
- `scheduler-001`: Servicio + PassRole: iam:PassRole + scheduler:CreateSchedule
- `ssm-003`: Servicio + PassRole: iam:PassRole + ssm:CreateDocument + ssm:StartAutomationExecution
- `stepfunctions-001`: Servicio + PassRole: iam:PassRole + states:CreateStateMachine + states:StartExecution
- `stepfunctions-002`: Recurso existente: states:UpdateStateMachine + states:StartExecution

## Disposición de cada entrada fuente

Toda entrada leída aparece exactamente una vez. pathfinding.cloud: 91, cloud-audit: 60 (+4 laterales), Pacu: 28 métodos.

### pathfinding.cloud

- `pf:apprunner-001`: patrón `apprunner-001`
- `pf:apprunner-002`: patrón `apprunner-002`
- `pf:batch-001`: plegada en `batch-002`
- `pf:batch-002`: patrón `batch-002`
- `pf:batch-003`: plegada en `batch-002`
- `pf:bedrock-001`: plegada en `bedrock-002`
- `pf:bedrock-002`: patrón `bedrock-002`
- `pf:bedrock-003`: plegada en `bedrock-004`
- `pf:bedrock-004`: patrón `bedrock-004`
- `pf:bedrock-005`: plegada en `bedrock-004`
- `pf:bedrock-006`: plegada en `bedrock-007`
- `pf:bedrock-007`: patrón `bedrock-007`
- `pf:braket-001`: patrón `braket-001`
- `pf:cloudformation-001`: patrón `cloudformation-001`
- `pf:cloudformation-002`: patrón `cloudformation-002`
- `pf:cloudformation-003`: patrón `cloudformation-003`
- `pf:cloudformation-004`: patrón `cloudformation-004`
- `pf:cloudformation-005`: patrón `cloudformation-005`
- `pf:codebuild-001`: plegada en `codebuild-002`
- `pf:codebuild-002`: patrón `codebuild-002`
- `pf:codebuild-003`: patrón `codebuild-003`
- `pf:codebuild-004`: plegada en `codebuild-003`
- `pf:codedeploy-001`: patrón `codedeploy-001`
- `pf:cognitoidentity-001`: patrón `cognitoidentity-001`
- `pf:datapipeline-001`: patrón `datapipeline-001`
- `pf:ec2-001`: patrón `ec2-001`
- `pf:ec2-002`: patrón `ec2-002`
- `pf:ec2-003`: patrón `ec2-003`
- `pf:ec2-005`: patrón `ec2-005`
- `pf:ec2instanceconnect-003`: patrón `ec2instanceconnect-003`
- `pf:ecs-001`: plegada en `ecs-003`
- `pf:ecs-002`: plegada en `ecs-008`
- `pf:ecs-003`: patrón `ecs-003`
- `pf:ecs-004`: plegada en `ecs-008`
- `pf:ecs-005`: plegada en `ecs-009`
- `pf:ecs-006`: patrón `ecs-006`
- `pf:ecs-007`: plegada en `ecs-009`
- `pf:ecs-008`: patrón `ecs-008`
- `pf:ecs-009`: patrón `ecs-009`
- `pf:emr-001`: patrón `emr-001`
- `pf:emrserverless-001`: patrón `emrserverless-001`
- `pf:gamelift-001`: patrón `gamelift-001`
- `pf:glue-001`: patrón `glue-001`
- `pf:glue-002`: patrón `glue-002`
- `pf:glue-003`: patrón `glue-003`
- `pf:glue-004`: patrón `glue-004`
- `pf:glue-005`: patrón `glue-005`
- `pf:glue-006`: patrón `glue-006`
- `pf:glue-007`: patrón `glue-007`
- `pf:iam-001`: patrón `createpolicyversion`
- `pf:iam-002`: patrón `createaccesskey`
- `pf:iam-003`: plegada en `createaccesskey`
- `pf:iam-004`: patrón `createloginprofile`
- `pf:iam-005`: patrón `putinlinepolicy`
- `pf:iam-006`: patrón `createloginprofile`
- `pf:iam-007`: patrón `putinlinepolicy`
- `pf:iam-008`: patrón `attachpolicy`
- `pf:iam-009`: patrón `attachpolicy`
- `pf:iam-010`: patrón `attachpolicy`
- `pf:iam-011`: patrón `putinlinepolicy`
- `pf:iam-012`: patrón `updateassumerolepolicy`
- `pf:iam-013`: patrón `addusertogroup`
- `pf:iam-014`: plegada en `attachpolicy`
- `pf:iam-015`: plegada en `attachpolicy, createaccesskey`
- `pf:iam-016`: plegada en `createpolicyversion`
- `pf:iam-017`: plegada en `putinlinepolicy`
- `pf:iam-018`: plegada en `createaccesskey, putinlinepolicy`
- `pf:iam-019`: plegada en `attachpolicy, updateassumerolepolicy`
- `pf:iam-020`: plegada en `createpolicyversion, updateassumerolepolicy`
- `pf:iam-021`: plegada en `putinlinepolicy, updateassumerolepolicy`
- `pf:imagebuilder-001`: patrón `imagebuilder-001`
- `pf:kinesisanalytics-001`: patrón `kinesisanalytics-001`
- `pf:lambda-001`: patrón `lambda-001`
- `pf:lambda-002`: patrón `lambda-002`
- `pf:lambda-003`: patrón `lambda-003`
- `pf:lambda-004`: plegada en `lambda-003`
- `pf:lambda-005`: plegada en `lambda-003`
- `pf:lambda-006`: patrón `lambda-006`
- `pf:omics-001`: patrón `omics-001`
- `pf:sagemaker-001`: patrón `sagemaker-001`
- `pf:sagemaker-002`: patrón `sagemaker-002`
- `pf:sagemaker-003`: patrón `sagemaker-003`
- `pf:sagemaker-004`: patrón `sagemaker-004`
- `pf:sagemaker-005`: patrón `sagemaker-005`
- `pf:scheduler-001`: patrón `scheduler-001`
- `pf:ssm-001`: patrón `ssm-001`
- `pf:ssm-002`: patrón `ssm-002`
- `pf:ssm-003`: patrón `ssm-003`
- `pf:stepfunctions-001`: patrón `stepfunctions-001`
- `pf:stepfunctions-002`: patrón `stepfunctions-002`
- `pf:sts-001`: excluida (curación): Depende por completo de la trust policy del rol destino (la propia fuente lo llama confianza bidireccional). No se puede evaluar desde una política de identidad pegada.

### cloud-audit

- `ca:AddUserToGroup`: patrón `addusertogroup`
- `ca:AppRunner:UpdateService`: patrón `apprunner-002`
- `ca:AttachGroupPolicy`: patrón `attachpolicy`
- `ca:AttachRolePolicy`: plegada en `attachpolicy`
- `ca:AttachUserPolicy`: patrón `attachpolicy`
- `ca:CodeBuild:UpdateProject`: plegada en `codebuild-002`
- `ca:CreateAccessKey`: patrón `createaccesskey`
- `ca:CreateLoginProfile`: patrón `createloginprofile`
- `ca:CreatePolicyVersion`: patrón `createpolicyversion`
- `ca:CreateServiceLinkedRole`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Create service-linked role with service-managed admin policies».
- `ca:DeactivateMFADevice`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Remove MFA from user, bypass MFA-required policies».
- `ca:DeleteRolePermissionsBoundary`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría permission_boundary, «Remove permission boundary defense on a role».
- `ca:DeleteRolePolicy`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Remove blocking inline policy on assumable role».
- `ca:DeleteUserPermissionsBoundary`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría permission_boundary, «Remove permission boundary defense on a user».
- `ca:DeleteUserPolicy`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Remove blocking inline policy on a user (deny removal)».
- `ca:DeleteVirtualMFADevice`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Delete virtual MFA device, bypass MFA-required policies».
- `ca:DetachRolePolicy`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Detach blocking managed policy from assumable role».
- `ca:DetachUserPolicy`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría iam_self_mutation, «Detach blocking managed policy from a user (deny removal)».
- `ca:EC2InstanceConnect:SendSSHPublicKey`: no usada (incompleta frente a ec2instanceconnect-003)
- `ca:Glue:UpdateDevEndpoint`: patrón `glue-002`
- `ca:InstanceProfileRoleSwap`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría passrole_service, «Swap role on existing instance profile to gain privileged role».
- `ca:Lambda:AddLayerVersionPermission`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría resource_policy_abuse, «Share malicious Lambda layer used by privileged functions».
- `ca:Lambda:AddPermission`: no usada (incompleta frente a lambda-005, lambda-006)
- `ca:PassRole+AppRunner:CreateService`: patrón `apprunner-001`
- `ca:PassRole+Bedrock:CreateAgent`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría passrole_service, «Admin via Bedrock agent invoking AWS APIs with privileged role».
- `ca:PassRole+CloudFormation`: patrón `cloudformation-001`
- `ca:PassRole+CloudFormation:UpdateStack`: plegada en `cloudformation-002`
- `ca:PassRole+CodeBuild:CreateProject`: plegada en `codebuild-002`
- `ca:PassRole+DataPipeline`: no usada (incompleta frente a datapipeline-001)
- `ca:PassRole+EC2`: patrón `ec2-001`
- `ca:PassRole+EC2:AssociateInstanceProfile`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Attach privileged instance profile to running EC2 instance».
- `ca:PassRole+EC2:ReplaceInstanceProfileAssociation`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Replace instance profile on running EC2 with privileged role».
- `ca:PassRole+ECS`: plegada en `ecs-008`
- `ca:PassRole+ECS:RegisterTaskDefinition`: no usada (incompleta frente a ecs-001, ecs-002, ecs-003, ecs-004, ecs-005)
- `ca:PassRole+ECS:UpdateService`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad CRITICAL, categoría passrole_service, «Replace task definition on running ECS service with privileged role».
- `ca:PassRole+Glue`: patrón `glue-001`
- `ca:PassRole+Glue:CreateJob`: no usada (incompleta frente a glue-003, glue-004)
- `ca:PassRole+Glue:CreateSession`: no usada (incompleta frente a glue-007)
- `ca:PassRole+Glue:UpdateJob`: no usada (incompleta frente a glue-005, glue-006)
- `ca:PassRole+Lambda`: patrón `lambda-001`
- `ca:PassRole+Lambda:CreateEventSourceMapping`: patrón `lambda-002`
- `ca:PassRole+SageMaker:CreateNotebookInstance`: patrón `sagemaker-001`
- `ca:PassRole+SageMaker:CreateProcessingJob`: patrón `sagemaker-003`
- `ca:PassRole+SageMaker:CreateTrainingJob`: patrón `sagemaker-002`
- `ca:PassRole+StepFunctions:CreateStateMachine`: no usada (incompleta frente a stepfunctions-001)
- `ca:PutGroupPolicy`: patrón `putinlinepolicy`
- `ca:PutRolePermissionsBoundary`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría permission_boundary, «Replace permission boundary with permissive one».
- `ca:PutRolePolicy`: plegada en `putinlinepolicy`
- `ca:PutUserPermissionsBoundary`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría permission_boundary, «Replace permission boundary with permissive one».
- `ca:PutUserPolicy`: patrón `putinlinepolicy`
- `ca:SSM:GetParameter`: excluida (curación): Lectura de datos (parámetros), no un camino de escalación definido por permisos IAM. Clasificarlo como escalación sería inexacto.
- `ca:SSM:SendCommand`: patrón `ssm-002`
- `ca:SSM:StartSession`: patrón `ssm-001`
- `ca:SageMaker:CreatePresignedNotebookUrl`: patrón `sagemaker-004`
- `ca:SetDefaultPolicyVersion`: patrón `setdefaultpolicyversion`
- `ca:UpdateAccessKey`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría credential_access, «Re-enable disabled access key for another user».
- `ca:UpdateAssumeRolePolicy`: plegada en `updateassumerolepolicy`
- `ca:UpdateFunctionCode`: patrón `lambda-003`
- `ca:UpdateFunctionConfiguration`: eXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente que coincida y sin relación con un camino de pathfinding.cloud. Dato de la fuente: severidad HIGH, categoría lambda_code_mod, «Layer injection to hijack Lambda execution».
- `ca:UpdateLoginProfile`: patrón `createloginprofile`

### Pacu

- `pacu:AddUserToGroup`: patrón `addusertogroup`
- `pacu:AttachGroupPolicy`: patrón `attachpolicy`
- `pacu:AttachRolePolicy [iam:attachrolepolicy + sts:assumerole]`: plegada en `attachpolicy`
- `pacu:AttachRolePolicy [iam:attachrolepolicy]`: patrón `attachpolicy`
- `pacu:AttachUserPolicy`: patrón `attachpolicy`
- `pacu:CodeStarCreateProjectFromTemplate`: excluida (curación): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).
- `pacu:CodeStarCreateProjectThenAssociateTeamMember`: excluida (curación): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).
- `pacu:CreateAccessKey`: patrón `createaccesskey`
- `pacu:CreateEC2WithExistingIP`: patrón `ec2-001`
- `pacu:CreateLoginProfile`: patrón `createloginprofile`
- `pacu:CreateNewPolicyVersion`: patrón `createpolicyversion`
- `pacu:EditExistingLambdaFunctionWithRole`: patrón `lambda-003`
- `pacu:PassExistingRoleToNewCloudFormation`: patrón `cloudformation-001`
- `pacu:PassExistingRoleToNewCodeStarProject`: excluida (curación): AWS CodeStar discontinuó la creación de proyectos el 2024-07-31 (https://aws.amazon.com/codestar/faqs/).
- `pacu:PassExistingRoleToNewDataPipeline`: no usada (incompleta frente a datapipeline-001)
- `pacu:PassExistingRoleToNewGlueDevEndpoint`: plegada en `glue-001`
- `pacu:PassExistingRoleToNewLambdaThenInvoke`: patrón `lambda-001`
- `pacu:PassExistingRoleToNewLambdaThenInvokeCrossAccount`: patrón `lambda-006`
- `pacu:PassExistingRoleToNewLambdaThenTriggerWithExistingDynamo`: patrón `lambda-002`
- `pacu:PassExistingRoleToNewLambdaThenTriggerWithNewDynamo`: plegada en `lambda-002`
- `pacu:PutGroupPolicy`: patrón `putinlinepolicy`
- `pacu:PutRolePolicy [iam:putrolepolicy + sts:assumerole]`: plegada en `putinlinepolicy`
- `pacu:PutRolePolicy [iam:putrolepolicy]`: patrón `putinlinepolicy`
- `pacu:PutUserPolicy`: patrón `putinlinepolicy`
- `pacu:SetExistingDefaultPolicyVersion`: patrón `setdefaultpolicyversion`
- `pacu:UpdateExistingGlueDevEndpoint`: patrón `glue-002`
- `pacu:UpdateLoginProfile`: patrón `createloginprofile`
- `pacu:UpdateRolePolicyToAssumeIt`: plegada en `updateassumerolepolicy`

### cloud-audit: categoría 9 (laterales, grafo de trust de la cuenta)

No evaluables desde una política pegada: requieren las trust policies de todos los roles de la cuenta. El modo cuenta los usa.

- `ca:AssumeRole:Direct`: usado solo en el modo cuenta (análisis de grafo de cuenta)
- `ca:AssumeRole:Chain`: usado solo en el modo cuenta (análisis de grafo de cuenta)
- `ca:AssumeRole:WildcardTrust`: usado solo en el modo cuenta (análisis de grafo de cuenta)
- `ca:AssumeRole:CrossAccountRoot`: usado solo en el modo cuenta (análisis de grafo de cuenta)

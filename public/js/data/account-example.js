// Cuenta de EJEMPLO para el modo cuenta: completamente ficticia (cuenta 111111111111, nombres inventados).
// Tiene la forma de `aws iam get-account-authorization-details` y muestra cada tipo de hallazgo.
(function(){
  var A = "111111111111";
  var arn = function(kind, name){ return "arn:aws:iam::" + A + ":" + kind + "/" + name; };
  var doc = function(){ return { Version: "2012-10-17", Statement: Array.prototype.slice.call(arguments) }; };
  var allow = function(action, resource){ return { Effect: "Allow", Action: action, Resource: resource || "*" }; };
  var trust = function(principal, condition){
    var s = { Effect: "Allow", Principal: principal, Action: "sts:AssumeRole" };
    if (condition) s.Condition = condition;
    return doc(s);
  };
  var admin = [{ PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }];
  var role = function(name, trustDoc, extra){
    var r = { RoleName: name, Arn: arn("role", name), Path: "/", AssumeRolePolicyDocument: trustDoc,
              RolePolicyList: [], AttachedManagedPolicies: [] };
    for (var k in (extra || {})) r[k] = extra[k];
    return r;
  };
  var d = window.IAMLensData = window.IAMLensData || {};
  d.accountExample = {
    UserDetailList: [
      { UserName: "ana.admin", Arn: arn("user", "ana.admin"), Path: "/", GroupList: ["plataforma"],
        UserPolicyList: [], AttachedManagedPolicies: [] },
      { UserName: "dev-ci", Arn: arn("user", "dev-ci"), Path: "/ci/", GroupList: ["developers"],
        UserPolicyList: [{ PolicyName: "ci-deploy", PolicyDocument: doc(allow("iam:PassRole"), allow("s3:PutObject", "arn:aws:s3:::artefactos-ci/*")) }],
        AttachedManagedPolicies: [] },
      { UserName: "soporte", Arn: arn("user", "soporte"), Path: "/", GroupList: [],
        UserPolicyList: [{ PolicyName: "soporte-asumir", PolicyDocument: doc(allow("sts:AssumeRole", arn("role", "ops-lectura"))) }],
        AttachedManagedPolicies: [] },
      { UserName: "guardia", Arn: arn("user", "guardia"), Path: "/", GroupList: [],
        UserPolicyList: [{ PolicyName: "guardia-emergencia", PolicyDocument: doc(allow("sts:AssumeRole", arn("role", "ops-admin"))) }],
        AttachedManagedPolicies: [] },
      { UserName: "rrhh-altas", Arn: arn("user", "rrhh-altas"), Path: "/", GroupList: [],
        UserPolicyList: [{ PolicyName: "altas-de-usuarios", PolicyDocument: doc(allow(["iam:CreateAccessKey", "iam:CreateLoginProfile"], arn("user", "*"))) }],
        AttachedManagedPolicies: [] },
      { UserName: "auditor", Arn: arn("user", "auditor"), Path: "/", GroupList: [],
        UserPolicyList: [], AttachedManagedPolicies: [{ PolicyName: "auditoria-lectura", PolicyArn: arn("policy", "auditoria-lectura") }],
        PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: arn("policy", "limite-lectura") } }
    ],
    GroupDetailList: [
      { GroupName: "plataforma", Arn: arn("group", "plataforma"), Path: "/", GroupPolicyList: [], AttachedManagedPolicies: admin },
      { GroupName: "developers", Arn: arn("group", "developers"), Path: "/",
        GroupPolicyList: [{ PolicyName: "lambda-dev", PolicyDocument: doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:GetFunction"])) }],
        AttachedManagedPolicies: [] }
    ],
    RoleDetailList: [
      role("ops-lectura", trust({ AWS: "arn:aws:iam::" + A + ":root" }), {
        RolePolicyList: [{ PolicyName: "escalar-a-deploy", PolicyDocument: doc(allow("sts:AssumeRole", arn("role", "deploy-pipeline"))) }] }),
      role("deploy-pipeline", trust({ AWS: arn("role", "ops-lectura") }), { AttachedManagedPolicies: admin }),
      role("ops-admin", trust({ AWS: "arn:aws:iam::" + A + ":root" }, { Bool: { "aws:MultiFactorAuthPresent": "true" } }), { AttachedManagedPolicies: admin }),
      role("integracion-socio", trust({ AWS: "arn:aws:iam::222222222222:root" }), {
        RolePolicyList: [{ PolicyName: "lectura-reportes", PolicyDocument: doc(allow(["s3:GetObject", "s3:ListBucket"], ["arn:aws:s3:::reportes", "arn:aws:s3:::reportes/*"])) }] }),
      role("legacy-abierto", trust("*"), {
        RolePolicyList: [{ PolicyName: "lectura-general", PolicyDocument: doc(allow("ec2:Describe*")) }] }),
      role("lambda-admin-legacy", trust({ Service: "lambda.amazonaws.com" }), { AttachedManagedPolicies: admin }),
      role("lambda-ejecucion", trust({ Service: "lambda.amazonaws.com" }), {
        RolePolicyList: [{ PolicyName: "logs", PolicyDocument: doc(allow(["logs:CreateLogStream", "logs:PutLogEvents"])) }] }),
      role("AWSServiceRoleForSupport", trust({ Service: "support.amazonaws.com" }), { Path: "/aws-service-role/support.amazonaws.com/" })
    ],
    Policies: [
      { PolicyName: "AdministratorAccess", Arn: "arn:aws:iam::aws:policy/AdministratorAccess", DefaultVersionId: "v1",
        PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: doc(allow("*")) }] },
      { PolicyName: "auditoria-lectura", Arn: arn("policy", "auditoria-lectura"), DefaultVersionId: "v1",
        PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: doc(allow(["iam:Get*", "iam:List*", "iam:PassRole", "ec2:RunInstances"])) }] },
      { PolicyName: "limite-lectura", Arn: arn("policy", "limite-lectura"), DefaultVersionId: "v1",
        PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: doc(allow(["iam:Get*", "iam:List*"])) }] }
    ]
  };
})();

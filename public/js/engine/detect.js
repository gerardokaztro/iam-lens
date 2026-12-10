// ================= MOTOR: QUÉ ES LA ENTRADA =================
// Reconoce si un JSON es una política, un plan de Terraform o un export de get-account-authorization-details.
(function(){
  const E = window.IAMLens.engine;
  const isObj = v => v && typeof v === "object" && !Array.isArray(v);
  function detect(json){
    if (!isObj(json)) return null;
    if (E.terraform && E.terraform.isPlan(json)) return "plan";
    if (["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"].some(k => Array.isArray(json[k]))) return "account";
    if ("Statement" in json) return "policy";
    return null;
  }
  const LABEL = { plan: "plan de Terraform", account: "export de cuenta (get-account-authorization-details)", policy: "política IAM" };
  E.detect = detect;
  E.detectLabel = kind => LABEL[kind] || "desconocido";
})();

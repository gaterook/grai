/**
 * Kubernetes connector ({@code kubernetes}), report 08.
 *
 * <p>Reads ({@code k8s_get}, {@code k8s_logs}, {@code k8s_top} from the metrics API, {@code k8s_rollout_history}) and
 * six changes that default to Approval: {@code k8s_rollout_restart} (merge patch with a uid precondition),
 * {@code k8s_rollout_undo} (the pod template of an earlier revision, its diff, a uid precondition and both templates
 * pinned), {@code k8s_scale} (the scale subresource with uid and resourceVersion preconditions), {@code k8s_apply}
 * (server-side dry run, the diff the approver sees, a resourceVersion precondition), {@code k8s_delete} (one object,
 * a dry run, a uid precondition) and {@code k8s_exec} (one command in a running container over a WebSocket of the
 * remote command protocol, the pod's uid pinned, its output bounded). No attach, cp or port-forward tools exist. Step
 * C6 implements execution; this package has the final manifest.
 */
package com.gaterook.connectors.kubernetes;

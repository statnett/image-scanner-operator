package stas

import (
	"context"
	"fmt"
	"time"

	"github.com/opencontainers/go-digest"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	kstatus "sigs.k8s.io/cli-utils/pkg/kstatus/status"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"

	stasv1alpha1 "github.com/statnett/image-scanner-operator/api/stas/v1alpha1"
	"github.com/statnett/image-scanner-operator/internal/config"
	"github.com/statnett/image-scanner-operator/internal/config/feature"
	"github.com/statnett/image-scanner-operator/internal/controller"
	staserrors "github.com/statnett/image-scanner-operator/internal/errors"
	"github.com/statnett/image-scanner-operator/internal/trivy"
)

// ContainerImageScanReconciler reconciles a ContainerImageScan object.
type ContainerImageScanReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	config.Config
	EventChan chan event.GenericEvent
}

//+kubebuilder:rbac:groups=stas.statnett.no,resources=containerimagescans,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=stas.statnett.no,resources=containerimagescans/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=stas.statnett.no,resources=containerimagescans/finalizers,verbs=update
//+kubebuilder:rbac:groups=batch,resources=jobs,verbs=create;delete,namespace=image-scanner

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.13.0/pkg/reconcile
func (r *ContainerImageScanReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	log.Info("ContainerImageScan reconciliation started",
		"namespace", req.Namespace,
		"name", req.Name,
	)

	fn := func(c context.Context) (ctrl.Result, error) {
		cis := &stasv1alpha1.ContainerImageScan{}
		if err := r.Get(ctx, req.NamespacedName, cis); err != nil {
			log.Info("Failed to get ContainerImageScan",
				"namespace", req.Namespace,
				"name", req.Name,
				"error", err.Error(),
			)

			return ctrl.Result{}, staserrors.Ignore(err, apierrors.IsNotFound)
		}

		log := logf.FromContext(ctx)

		log.Info("ContainerImageScan fetched",
			"namespace", cis.Namespace,
			"name", cis.Name,
			"generation", cis.Generation,
			"lastScanTime", cis.Status.LastScanTime,
		)

		if r.ReuseScanResults {
			log.Info("Checking for reusable scan result",
				"enabled", r.ReuseScanResults,
				"digest", cis.Spec.Digest,
			)

			latest, err := r.latestDigestScan(ctx, cis.Spec.Digest)
			if err != nil {
				return ctrl.Result{}, err
			}

			if latest == nil {
				log.Info("No previous scan found for digest",
					"digest", cis.Spec.Digest,
				)
			} else {
				log.Info("Found previous scan for digest",
					"currentCIS", cis.Name,
					"latestCIS", latest.Name,
					"latestNamespace", latest.Namespace,
					"latestLastScanTime", latest.Status.LastScanTime,
					"latestLastSuccessfulScanTime", latest.Status.LastSuccessfulScanTime,
					"scanInterval", r.ScanInterval,
					"age", time.Since(latest.Status.LastSuccessfulScanTime.Time),
					"willReuse", time.Since(latest.Status.LastSuccessfulScanTime.Time) < r.ScanInterval,
				)
			}

			// Copy result of latest digest scan if within scan interval
			if latest != nil && time.Since(latest.Status.LastSuccessfulScanTime.Time) < r.ScanInterval {
				if config.DefaultFeatureGate.Enabled(feature.PolicyReport) {
					err = newPolicyReportPatch(cis).
						withResults(latest.Status.Vulnerabilities, latest.Status.VulnerabilitySummary, nil).
						apply(ctx, r.Client, r.Scheme)
					if err != nil {
						return ctrl.Result{}, err
					}
				}

				return ctrl.Result{}, newContainerImageStatusPatch(cis).
					withResults(latest.Status.Vulnerabilities, latest.Status.VulnerabilitySummary, nil).
					withScanJob(latest.Status.LastScanJobUID, true, *latest.Status.LastSuccessfulScanTime).
					apply(ctx, r.Client)
			}
		}

		if r.ActiveScanJobLimit > 0 {
			count, err := r.activeScanJobCount(ctx)
			if err != nil {
				return ctrl.Result{}, err
			}

			log.Info("Checking active scan Job limit",
				"activeJobs", count,
				"limit", r.ActiveScanJobLimit,
				"limitReached", count >= r.ActiveScanJobLimit,
			)

			if count >= r.ActiveScanJobLimit {
				// Max number of active scan jobs reached. Requeue request with some delay.
				log.Info("Active scan Job limit reached; requeuing",
					"activeJobs", count,
					"limit", r.ActiveScanJobLimit,
				)

				return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
			}
		}

		return r.reconcile(ctx, cis)
	}

	return controller.Reconcile(ctx, fn)
}

// latestDigestScan returns the most recently scanned CIS with the specified digest.
func (r *ContainerImageScanReconciler) latestDigestScan(ctx context.Context, dig digest.Digest) (*stasv1alpha1.ContainerImageScan, error) {
	cisList := &stasv1alpha1.ContainerImageScanList{}

	listOps := []client.ListOption{
		client.MatchingFields{indexDigest: string(dig)},
	}
	if err := r.List(ctx, cisList, listOps...); err != nil {
		return nil, err
	}

	var (
		latest   *stasv1alpha1.ContainerImageScan
		scanTime *time.Time
	)

	for _, c := range cisList.Items {
		if c.Status.LastSuccessfulScanTime == nil {
			continue
		}

		if scanTime == nil || c.Status.LastSuccessfulScanTime.After(*scanTime) {
			scanTime = &c.Status.LastSuccessfulScanTime.Time
			latest = &c
		}
	}

	return latest, nil
}

func (r *ContainerImageScanReconciler) activeScanJobCount(ctx context.Context) (int, error) {
	listOps := []client.ListOption{
		client.InNamespace(r.ScanJobNamespace),
		client.MatchingFields{indexJobCondition: jobNotFinished},
	}

	list := &batchv1.JobList{}
	if err := r.List(ctx, list, listOps...); err != nil {
		return 0, err
	}

	return len(list.Items), nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *ContainerImageScanReconciler) SetupWithManager(mgr ctrl.Manager) error {
	var predicates []predicate.Predicate
	if r.ScanNamespaceExcludeRegexp != nil {
		predicates = append(predicates, predicate.Not(namespaceMatchRegexp(r.ScanNamespaceExcludeRegexp)))
	}

	if r.ScanNamespaceIncludeRegexp != nil {
		predicates = append(predicates, namespaceMatchRegexp(r.ScanNamespaceIncludeRegexp))
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&stasv1alpha1.ContainerImageScan{},
			builder.WithPredicates(
				predicate.GenerationChangedPredicate{},
				ignoreDeletionPredicate(),
				predicate.Not(cisScannedInInterval(r.ScanInterval)),
			)).
		WithEventFilter(predicate.And(predicates...)).
		WatchesRawSource(source.Channel(r.EventChan, &handler.EnqueueRequestForObject{})).
		Complete(r)
}

func (r *ContainerImageScanReconciler) reconcile(ctx context.Context, cis *stasv1alpha1.ContainerImageScan) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("Reconciling")

	result := ctrl.Result{}

	scanJob, err := r.newScanJob(ctx, cis)
	if err != nil {
		return result, err
	}

	// Jobs are highly immutable, so not attempting to update
	err = r.Create(ctx, scanJob)
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing := &batchv1.Job{}
			if getErr := r.Get(ctx, client.ObjectKeyFromObject(scanJob), existing); getErr != nil {
				return result, getErr
			}

			if !isJobComplete(existing) && !isJobFailed(existing) {
				// Scan job already exists and is still running. Deleting it here would
				// kill an in-progress scan and immediately recreate it, which can
				// livelock indefinitely for any scan that takes longer than the
				// rescan check interval (RescanTrigger keeps requeuing stale CISes
				// on a fixed tick, without knowing a scan is already in flight).
				// Let the running job finish; ScanJobReconciler will pick up its
				// result and update the CIS status once it completes.
				logf.FromContext(ctx).V(1).Info("Scan job already exists and is still running, not recreating", "job", existing.Name)

				return result, nil
			}

			// Job already exists but is finished (e.g. not yet cleaned up by TTL);
			// delete it and requeue so a fresh scan job can be created.
			err = r.Delete(ctx, scanJob, client.PropagationPolicy(metav1.DeletePropagationBackground))
			result.RequeueAfter = 5 * time.Second

			return result, err
		}

		return result, err
	}

	return result, newContainerImageStatusPatch(cis).
		withCondition(
			metav1ac.Condition().
				WithType(string(kstatus.ConditionReconciling)).
				WithStatus(metav1.ConditionTrue).
				WithReason("ScanJobCreated").
				WithMessage(fmt.Sprintf("Job '%s' created to scan image.", scanJob.Name)),
		).
		apply(ctx, r.Client)
}

func (r *ContainerImageScanReconciler) newScanJob(ctx context.Context, cis *stasv1alpha1.ContainerImageScan) (*batchv1.Job, error) {
	var nodeNames []string

	for _, or := range cis.OwnerReferences {
		pod := &corev1.Pod{}
		if err := r.Get(ctx, client.ObjectKey{Name: or.Name, Namespace: cis.Namespace}, pod); err != nil {
			if apierrors.IsNotFound(err) {
				// Owner might have been deleted; continue to next owner
				continue
			}

			return nil, err
		}

		if pod.Spec.NodeName != "" {
			nodeNames = append(nodeNames, pod.Spec.NodeName)
		}
	}

	job, err := trivy.NewImageScanJob(r.Config).
		OnPreferredNodes(nodeNames...).
		ForCIS(cis)
	if err != nil {
		return nil, err
	}

	return job, nil
}

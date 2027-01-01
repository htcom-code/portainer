package deployments

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/agent"
	"github.com/portainer/portainer/api/audit"
	"github.com/portainer/portainer/api/crypto"
	"github.com/portainer/portainer/api/dataservices"
	"github.com/portainer/portainer/api/dataservices/source"
	"github.com/portainer/portainer/api/git/update"
	"github.com/portainer/portainer/api/gitops/workflows"
	"github.com/portainer/portainer/api/http/security"
	"github.com/portainer/portainer/api/notifications"
	"github.com/portainer/portainer/api/scheduler"
	"github.com/portainer/portainer/api/stacks/stackutils"
	"github.com/portainer/portainer/pkg/authorization"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"
)

type StackAuthorMissingErr struct {
	stackID    int
	authorName string
}

func (e *StackAuthorMissingErr) Error() string {
	return fmt.Sprintf("stack's %v author %s is missing", e.stackID, e.authorName)
}

// ErrDeploymentInProgress is returned when a webhook is called while the redeployment
// that an earlier call started is still running.
var ErrDeploymentInProgress = errors.New("stack deployment is already in progress")

// webhookDeploymentTimeout is the limit that deployments started by a user have too.
const webhookDeploymentTimeout = 15 * time.Minute

var singleflightGroup = &singleflight.Group{}

// webhookDeployments holds the IDs of the stacks that a webhook is redeploying. The
// status of the stack is not enough, it only changes after the git check.
var webhookDeployments sync.Map

// RedeployWhenChanged pull and redeploy the stack when git repo changed
// Stack will always be redeployed if force deployment is set to true
func RedeployWhenChanged(ctx context.Context, stackID portainer.StackID, deployer StackDeployer, datastore dataservices.DataStore, gitService portainer.GitService, fileService portainer.FileService) error {
	return redeployStackWhenChanged(ctx, stackID, deployer, datastore, gitService, fileService, true, nil)
}

// RedeployWhenChangedFromWebhook pull and redeploy the stack when git repo changed, including inactive stacks.
// With variables it sets them in the environment of the stack and always redeploys.
func RedeployWhenChangedFromWebhook(ctx context.Context, stackID portainer.StackID, deployer StackDeployer, datastore dataservices.DataStore, gitService portainer.GitService, fileService portainer.FileService, variables map[string]string) error {
	return redeployStackWhenChanged(ctx, stackID, deployer, datastore, gitService, fileService, false, variables)
}

func redeployStackWhenChanged(ctx context.Context, stackID portainer.StackID, deployer StackDeployer, datastore dataservices.DataStore, gitService portainer.GitService, fileService portainer.FileService, skipInactive bool, variables map[string]string) error {
	stack, err := datastore.Stack().Read(stackID)
	if dataservices.IsErrObjectNotFound(err) {
		return scheduler.NewPermanentError(errors.WithMessagef(err, "failed to get the stack %v", stackID))
	} else if err != nil {
		return errors.WithMessagef(err, "failed to get the stack %v", stackID)
	}

	if skipInactive && stack.Status == portainer.StackStatusInactive {
		log.Debug().Int("stack_id", int(stack.ID)).Msg("skipping the redeploy of an inactive stack")

		return nil
	}

	// Webhook
	if stack.AutoUpdate != nil && stack.AutoUpdate.Webhook != "" {
		return redeployWhenChanged(ctx, stack, deployer, datastore, gitService, fileService, true, variables)
	}

	// Polling
	_, err, _ = singleflightGroup.Do(strconv.Itoa(int(stackID)), func() (any, error) {
		return nil, redeployWhenChanged(ctx, stack, deployer, datastore, gitService, fileService, false, nil)
	})

	return err
}

func redeployWhenChanged(ctx context.Context, stack *portainer.Stack, deployer StackDeployer, datastore dataservices.DataStore, gitService portainer.GitService, fileService portainer.FileService, webhook bool, variables map[string]string) error {
	log.Debug().Int("stack_id", int(stack.ID)).Msg("redeploying stack")

	// Only a webhook redeploys a stack that isn't git-based
	if stack.WorkflowID == 0 && !webhook {
		return nil
	}

	endpoint, err := datastore.Endpoint().Endpoint(stack.EndpointID)
	if dataservices.IsErrObjectNotFound(err) {
		return scheduler.NewPermanentError(
			errors.WithMessagef(err,
				"failed to find the environment %v associated to the stack %v",
				stack.EndpointID,
				stack.ID,
			),
		)
	} else if err != nil {
		return errors.WithMessagef(err, "failed to find the environment %v associated to the stack %v", stack.EndpointID, stack.ID)
	}

	author := cmp.Or(stack.UpdatedBy, stack.CreatedBy)

	user, err := datastore.User().UserByUsername(author)
	if err != nil {
		log.Warn().
			Int("stack_id", int(stack.ID)).
			Str("stack", stack.Name).
			Str("author", author).
			Int("endpoint_id", int(stack.EndpointID)).
			Msg("cannot auto update a stack, stack author user is missing")

		return &StackAuthorMissingErr{int(stack.ID), author}
	}

	warnReadOnlyAuthor(datastore, stack, user, endpoint)

	if !isEnvironmentOnline(endpoint) {
		return nil
	}

	if webhook {
		if _, running := webhookDeployments.LoadOrStore(stack.ID, struct{}{}); running {
			return ErrDeploymentInProgress
		}

		go func() {
			defer webhookDeployments.Delete(stack.ID)

			ctx, cancel := context.WithTimeout(ctx, webhookDeploymentTimeout)
			defer cancel()

			if err := redeployWhenChangedSecondStage(ctx, stack, deployer, datastore, gitService, fileService, user, endpoint, variables); err != nil {
				log.Error().Err(err).
					Int("stack_id", int(stack.ID)).
					Str("stack", stack.Name).
					Str("author", author).
					Int("endpoint_id", int(stack.EndpointID)).
					Msg("webhook failed to redeploy a stack")
			}
		}()

		return nil
	}

	return redeployWhenChangedSecondStage(ctx, stack, deployer, datastore, gitService, fileService, user, endpoint, variables)
}

func redeployWhenChangedSecondStage(
	ctx context.Context,
	stack *portainer.Stack,
	deployer StackDeployer,
	datastore dataservices.DataStore,
	gitService portainer.GitService,
	fileService portainer.FileService,
	user *portainer.User,
	endpoint *portainer.Endpoint,
	variables map[string]string,
) error {
	var (
		teamMemberships []portainer.TeamMembership
		networkAccess   *stackutils.NetworkAccess
	)
	if err := datastore.ViewTx(func(tx dataservices.DataStoreTx) error {
		var err error
		teamMemberships, err = tx.TeamMembership().TeamMembershipsByUserID(user.ID)
		if err != nil {
			return err
		}

		if stack.Type == portainer.KubernetesStack {
			return nil
		}

		networkAccess, err = LoadNetworkAccessTx(tx, endpoint.ID, user)

		return err
	}); err != nil {
		return err
	}

	if stack.WorkflowID == 0 {
		return redeployFileStack(ctx, stack, deployer, datastore, fileService, user, endpoint, networkAccess, variables)
	}

	userContext := source.NewUserContext(user, teamMemberships)
	gitSrc, file, err := workflows.GitSourceAndArtifactForStack(datastore, userContext, stack.WorkflowID, stack.ID)
	if err != nil {
		return errors.WithMessagef(err, "failed to load git config for stack %v", stack.ID)
	}

	if gitSrc == nil {
		return nil
	}

	gitConfig := workflows.MergeSourceAndFile(gitSrc, file)

	var gitCommitChangedOrForceUpdate bool

	if !stack.FromAppTemplate {
		updated, newHash, err := update.UpdateGitObject(ctx, gitService, fmt.Sprintf("stack:%d", stack.ID), gitConfig, false, stack.ProjectPath)
		if err != nil {
			if txErr := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
				return workflows.SaveStackStatus(tx, userContext, stack.WorkflowID, stack.ID, gitSrc.ID, err)
			}); txErr != nil {
				return fmt.Errorf("git check failed for stack %d: %w (and failed to persist status: %w)", stack.ID, err, txErr)
			}

			return err
		}

		if txErr := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
			return workflows.SaveStackStatus(tx, userContext, stack.WorkflowID, stack.ID, gitSrc.ID, nil)
		}); txErr != nil {
			return fmt.Errorf("failed to persist git sync status for stack %d: %w", stack.ID, txErr)
		}

		if updated {
			gitConfig.ConfigHash = newHash

			stack.UpdateDate = time.Now().Unix()
			gitCommitChangedOrForceUpdate = updated
		}

		if stack.AutoUpdate != nil && stack.AutoUpdate.ForceUpdate {
			gitCommitChangedOrForceUpdate = true
		}
	}

	if !gitCommitChangedOrForceUpdate && len(variables) == 0 {
		return nil
	}

	// Loaded before the status changes: every error after that has to record a result,
	// or the stack stays in the deploying status and refuses later webhook calls.
	registries, err := getUserRegistries(datastore, user, endpoint.ID)
	if dataservices.IsErrObjectNotFound(err) {
		return scheduler.NewPermanentError(err)
	} else if err != nil {
		return err
	}

	previousEnv := stack.Env
	stack.Env = withVariables(stack.Env, variables)

	if err := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		stackutils.PrepareStackStatusForDeployment(stack)
		return tx.Stack().Update(stack.ID, stack)
	}); err != nil {
		return errors.WithMessagef(err, "failed to set the deploying status for stack %v", stack.ID)
	}

	previousDeploymentInfo := stack.CurrentDeploymentInfo

	stack.CurrentDeploymentInfo = &portainer.StackDeploymentInfo{
		RepositoryURL:   gitConfig.URL,
		ReferenceName:   gitConfig.ReferenceName,
		ConfigFilePath:  gitConfig.ConfigFilePath,
		AdditionalFiles: stack.AdditionalFiles,
		ConfigHash:      gitConfig.ConfigHash,
		SourceID:        gitSrc.ID,
	}

	deployErr := deployStackAs(ctx, stack, deployer, fileService, user, endpoint, networkAccess, registries)
	if deployErr != nil {
		stack.CurrentDeploymentInfo = previousDeploymentInfo
		stack.Env = previousEnv
	}

	if err := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		stack.UpdateDate = time.Now().Unix()

		stackutils.UpdateStackStatusFromDeploymentResult(stack, deployErr)
		if err := tx.Stack().Update(stack.ID, stack); err != nil {
			return err
		}

		if deployErr != nil {
			return nil
		}

		newHash := gitConfig.ConfigHash

		return workflows.UpdateArtifactFileForStack(tx, stack.WorkflowID, stack.ID, gitSrc.ID, func(a *portainer.ArtifactFile) {
			a.Hash = newHash
			a.RefStatus = portainer.SourceStatusHealthy
			a.RefError = ""
			a.PathStatus = portainer.SourceStatusHealthy
			a.PathError = ""
		})
	}); err != nil {
		return errors.WithMessagef(err, "failed to update the stack %v", stack.ID)
	}

	return nil
}

// redeployFileStack pulls the images of a stack that isn't git-based and deploys its
// saved file again.
func redeployFileStack(
	ctx context.Context,
	stack *portainer.Stack,
	deployer StackDeployer,
	datastore dataservices.DataStore,
	fileService portainer.FileService,
	user *portainer.User,
	endpoint *portainer.Endpoint,
	networkAccess *stackutils.NetworkAccess,
	variables map[string]string,
) error {
	if stack.Type != portainer.DockerComposeStack && stack.Type != portainer.DockerSwarmStack {
		return errors.Errorf("cannot redeploy the file of stack %v, type %v is unsupported", stack.ID, stack.Type)
	}

	registries, err := getUserRegistries(datastore, user, endpoint.ID)
	if err != nil {
		return err
	}

	var previousEnv []portainer.Pair

	// Read again, as the stack may have been edited since the call came in
	if err := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		stack, err = tx.Stack().Read(stack.ID)
		if err != nil {
			return err
		}

		if stack.Status == portainer.StackStatusDeploying {
			return ErrDeploymentInProgress
		}

		previousEnv = stack.Env
		stack.Env = withVariables(stack.Env, variables)
		stackutils.PrepareStackStatusForDeployment(stack)

		return tx.Stack().Update(stack.ID, stack)
	}); err != nil {
		return errors.WithMessage(err, "failed to set the deploying status")
	}

	deployErr := deployStackAs(ctx, stack, deployer, fileService, user, endpoint, networkAccess, registries)

	if err := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
		current, err := tx.Stack().Read(stack.ID)
		if err != nil {
			return err
		}

		if deployErr != nil && len(variables) > 0 {
			current.Env = previousEnv
		}

		current.UpdateDate = time.Now().Unix()
		stackutils.UpdateStackStatusFromDeploymentResult(current, deployErr)

		return tx.Stack().Update(current.ID, current)
	}); err != nil {
		return errors.WithMessagef(err, "failed to update the stack %v", stack.ID)
	}

	return deployErr
}

// withVariables returns a copy of env in which variables are set.
func withVariables(env []portainer.Pair, variables map[string]string) []portainer.Pair {
	if len(variables) == 0 {
		return env
	}

	// Drops all entries of a variable, as the last one would win
	updated := slices.DeleteFunc(slices.Clone(env), func(pair portainer.Pair) bool {
		_, ok := variables[pair.Name]

		return ok
	})

	for _, name := range slices.Sorted(maps.Keys(variables)) {
		updated = append(updated, portainer.Pair{Name: name, Value: variables[name]})
	}

	return updated
}

// deployStackAs deploys stack with the permissions of user, and always pulls the images.
// The result goes to the activity log.
func deployStackAs(
	ctx context.Context,
	stack *portainer.Stack,
	deployer StackDeployer,
	fileService portainer.FileService,
	user *portainer.User,
	endpoint *portainer.Endpoint,
	networkAccess *stackutils.NetworkAccess,
	registries []portainer.Registry,
) error {
	err := runDeployment(ctx, stack, deployer, fileService, user, endpoint, networkAccess, registries)

	action := fmt.Sprintf("Redeploy stack %d (%s)", stack.ID, stack.Name)
	if info := stack.CurrentDeploymentInfo; info != nil && info.ConfigHash != "" {
		// Shortened as in Git, so that it fits in the table
		action += fmt.Sprintf(" at commit %.12s", info.ConfigHash)
	}

	// Without the error, which can contain what the stack is deployed with
	status := http.StatusOK
	if err != nil {
		status = http.StatusInternalServerError
	}

	audit.RecordAutomation(ctx, audit.ActivityLog{
		UserID:   user.ID,
		Username: user.Username,
		Context:  endpoint.Name,
		Action:   action,
		Status:   status,
	})

	commit := ""
	if info := stack.CurrentDeploymentInfo; info != nil {
		commit = info.ConfigHash
	}

	notifications.FromContext(ctx).PublishRedeploy("stack", stack.Name, endpoint.Name, commit, err != nil)

	return err
}

func runDeployment(
	ctx context.Context,
	stack *portainer.Stack,
	deployer StackDeployer,
	fileService portainer.FileService,
	user *portainer.User,
	endpoint *portainer.Endpoint,
	networkAccess *stackutils.NetworkAccess,
	registries []portainer.Registry,
) error {
	var err error

	prune := stack.Option != nil && stack.Option.Prune

	if err := ValidateStackForUser(ctx, stack, endpoint, user, networkAccess, deployer, fileService); err != nil {
		return err
	}
	switch stack.Type {
	case portainer.DockerComposeStack:
		if stackutils.IsRelativePathStack(stack) {
			err = deployer.DeployRemoteComposeStack(ctx, user.ID, stack, endpoint, registries, prune, true, false)
		} else {
			err = deployer.DeployComposeStack(ctx, stack, endpoint, registries, prune, true, false)
		}

		if err != nil {
			return errors.WithMessagef(err, "failed to deploy a docker compose stack %v", stack.ID)
		}
	case portainer.DockerSwarmStack:
		if stackutils.IsRelativePathStack(stack) {
			err = deployer.DeployRemoteSwarmStack(ctx, user.ID, stack, endpoint, registries, prune, true)
		} else {
			err = deployer.DeploySwarmStack(ctx, stack, endpoint, registries, prune, true)
		}
		if err != nil {
			return errors.WithMessagef(err, "failed to deploy a docker compose stack %v", stack.ID)
		}
	case portainer.KubernetesStack:
		log.Debug().Int("stack_id", int(stack.ID)).Msg("deploying a kube app")

		if err := deployer.DeployKubernetesStack(ctx, stack, endpoint, user); err != nil {
			return errors.WithMessagef(err, "failed to deploy a kubernetes app stack %v", stack.ID)
		}
	default:
		return errors.Errorf("cannot update stack, type %v is unsupported", stack.Type)
	}

	return nil
}

type erroredSwarmStack struct {
	stack    portainer.Stack
	endpoint *portainer.Endpoint
}

// ReconcileSwarmStackStatus flips errored Swarm stacks back to active once their live services recover.
func ReconcileSwarmStackStatus(ctx context.Context, datastore dataservices.DataStore, swarmStackManager portainer.SwarmStackManager) error {
	var erroredStacks []erroredSwarmStack

	if err := datastore.ViewTx(func(tx dataservices.DataStoreTx) error {
		stacks, err := tx.Stack().ReadAll(func(stack portainer.Stack) bool {
			return stack.Type == portainer.DockerSwarmStack && stack.Status == portainer.StackStatusError
		})
		if err != nil {
			return err
		}

		for _, stack := range stacks {
			endpoint, err := tx.Endpoint().Endpoint(stack.EndpointID)
			if err != nil {
				log.Warn().Err(err).Int("stack_id", int(stack.ID)).Msg("Failed to find the environment for stack status check")
				continue
			}

			erroredStacks = append(erroredStacks, erroredSwarmStack{stack: stack, endpoint: endpoint})
		}

		return nil
	}); err != nil {
		return errors.WithMessage(err, "failed to list errored swarm stacks")
	}

	for _, es := range erroredStacks {
		running, err := swarmStackManager.CheckRunningStatus(ctx, &es.stack, es.endpoint)
		if err != nil {
			log.Warn().Err(err).Int("stack_id", int(es.stack.ID)).Msg("Failed to check swarm stack status")
			continue
		}

		if !running {
			continue
		}

		if err := datastore.UpdateTx(func(tx dataservices.DataStoreTx) error {
			current, err := tx.Stack().Read(es.stack.ID)
			if err != nil {
				return err
			}

			if current.Status != portainer.StackStatusError {
				return nil
			}

			stackutils.UpdateStackStatusFromDeploymentResult(current, nil)

			return tx.Stack().Update(current.ID, current)
		}); err != nil {
			log.Error().Err(err).Int("stack_id", int(es.stack.ID)).Msg("Failed to update stack status after recovery")
		}
	}

	return nil
}

func getUserRegistries(datastore dataservices.DataStore, user *portainer.User, endpointID portainer.EndpointID) ([]portainer.Registry, error) {
	registries, err := datastore.Registry().ReadAll()
	if err != nil {
		return nil, errors.WithMessage(err, "unable to retrieve registries from the database")
	}

	if user.Role == portainer.AdministratorRole {
		return registries, nil
	}

	userMemberships, err := datastore.TeamMembership().TeamMembershipsByUserID(user.ID)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to fetch memberships of the stack author [%s]", user.Username)
	}

	filteredRegistries := make([]portainer.Registry, 0, len(registries))
	for _, registry := range registries {
		if security.AuthorizedRegistryAccess(&registry, user, userMemberships, endpointID) {
			filteredRegistries = append(filteredRegistries, registry)
		}
	}

	return filteredRegistries, nil
}

func isEnvironmentOnline(endpoint *portainer.Endpoint) bool {
	if endpoint.Type != portainer.AgentOnDockerEnvironment &&
		endpoint.Type != portainer.AgentOnKubernetesEnvironment {
		return true
	}

	tlsConfig, err := crypto.CreateTLSConfigurationFromDisk(endpoint.TLSConfig)
	if err != nil {
		return false
	}

	_, _, err = agent.GetAgentVersionAndPlatform(endpoint.URL, tlsConfig)
	return err == nil
}

// warnReadOnlyAuthor reports that a stack is still redeployed in the name of a user who
// can no longer change it. It was set up while they could, and stopping it would leave
// the stack without updates.
func warnReadOnlyAuthor(datastore dataservices.DataStore, stack *portainer.Stack, author *portainer.User, endpoint *portainer.Endpoint) {
	if author.Role == portainer.AdministratorRole {
		return
	}

	var readOnly bool
	if err := datastore.ViewTx(func(tx dataservices.DataStoreTx) error {
		memberships, err := tx.TeamMembership().TeamMembershipsByUserID(author.ID)
		if err != nil {
			return err
		}

		group, err := tx.EndpointGroup().Read(endpoint.GroupID)
		if err != nil {
			return err
		}

		readOnly = authorization.IsReadOnly(author.ID, memberships, endpoint, group)

		return nil
	}); err != nil {
		log.Debug().Err(err).Int("stack_id", int(stack.ID)).Msg("unable to resolve the role of the stack author")

		return
	}

	if readOnly {
		log.Warn().
			Int("stack_id", int(stack.ID)).
			Str("stack", stack.Name).
			Str("author", author.Username).
			Int("endpoint_id", int(endpoint.ID)).
			Msg("updating a stack whose author now has the read-only role for the environment")
	}
}

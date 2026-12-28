import { getEnvironments } from '@/react/portainer/environments/environment.service';
import { restoreOptions } from '@/react/portainer/init/InitAdminView/restore-options';

const REDIRECT_REASON_TIMEOUT = 'AdminInitTimeout';

angular.module('portainer.app').controller('InitAdminController', [
  '$scope',
  '$state',
  'Notifications',
  'Authentication',
  'StateManager',
  'SettingsService',
  'UserService',
  'BackupService',
  'StatusService',
  function ($scope, $state, Notifications, Authentication, StateManager, SettingsService, UserService, BackupService, StatusService) {
    $scope.restoreOptions = restoreOptions;

    $scope.restoreBackup = restoreBackup;
    $scope.canRestore = canRestore;

    $scope.logo = StateManager.getState().application.logo;
    $scope.RESTORE_FORM_TYPES = { S3: 's3', FILE: 'file' };

    $scope.formValues = {
      Username: 'admin',
      Password: '',
      ConfirmPassword: '',
      SetupToken: '',
      restoreFormType: $scope.RESTORE_FORM_TYPES.FILE,
    };

    $scope.state = {
      actionInProgress: false,
      showInitPassword: true,
      showRestorePortainer: false,
    };

    createAdministratorFlow();

    $scope.togglePanel = function () {
      $scope.state.showInitPassword = !$scope.state.showInitPassword;
      $scope.state.showRestorePortainer = !$scope.state.showRestorePortainer;
    };

    $scope.onChangeRestoreType = onChangeRestoreType;
    function onChangeRestoreType(value) {
      $scope.$evalAsync(() => {
        $scope.formValues.restoreFormType = value;
      });
    }

    $scope.createAdminUser = function () {
      var username = $scope.formValues.Username;
      var password = $scope.formValues.Password;

      $scope.state.actionInProgress = true;
      UserService.initAdministrator(username, password, $scope.formValues.SetupToken)
        .then(function success() {
          return Authentication.login(username, password);
        })
        .then(() => {
          return StateManager.initialize();
        })
        .then(function () {
          return getEnvironments({ limit: 100 });
        })
        .then(function success(data) {
          if (data.value.length !== 0) {
            return $state.go('portainer.home');
          }

          // On a fresh install (no environments yet), offer the edge compute setup
          // step before the environment wizard — unless edge compute was already
          // configured headlessly via the startup CLI flags, in which case skip
          // straight to the wizard. The step forwards to the wizard on submit/skip.
          return SettingsService.settings().then(function (settings) {
            return $state.go(settings.EnableEdgeComputeFeatures ? 'portainer.wizard' : 'portainer.init.edge');
          });
        })
        .catch(function error(err) {
          if (!handleError(err)) {
            Notifications.error('Failure', err, 'Unable to create administrator user');
          }
        })
        .finally(function final() {
          $scope.state.actionInProgress = false;
        });
    };

    function handleError(err) {
      if (err.status === 303) {
        const headers = err.response?.headers ?? {};
        if (headers['redirect-reason'] === REDIRECT_REASON_TIMEOUT) {
          window.location.href = '/timeout.html';
        }
        return true;
      }
      if (err.status === 403) {
        Notifications.error('Failure', err, 'Setup token is missing or invalid. Find the current token in the Portainer server logs.');
        return true;
      }
      return false;
    }

    function createAdministratorFlow() {
      SettingsService.publicSettings()
        .then(function success(data) {
          $scope.requiredPasswordLength = data.RequiredPasswordLength;
          $scope.requiresSetupToken = data.RequiresSetupToken;
          if (!data.RequiresSetupToken) {
            // The server refuses to restore from S3 then
            $scope.restoreOptions = restoreOptions.filter((option) => option.value !== $scope.RESTORE_FORM_TYPES.S3);
          }
        })
        .catch(function error(err) {
          Notifications.error('Failure', err, 'Unable to retrieve application settings');
        });

      UserService.administratorExists()
        .then(function success(exists) {
          if (exists) {
            $state.go('portainer.wizard');
          }
        })
        .catch(function error(err) {
          Notifications.error('Failure', err, 'Unable to verify administrator account existence');
        });
    }

    function canRestore() {
      const { restoreFormType, SetupToken, BackupFile, AccessKeyId, SecretAccessKey, BucketName, Filename } = $scope.formValues;
      if ($scope.state.backupInProgress || ($scope.requiresSetupToken && !SetupToken)) {
        return false;
      }

      if (restoreFormType === $scope.RESTORE_FORM_TYPES.S3) {
        return !!(AccessKeyId && SecretAccessKey && BucketName && Filename);
      }

      return !!BackupFile;
    }

    function restoreBackup() {
      const { restoreFormType, SetupToken, BackupFile, Password, AccessKeyId, SecretAccessKey, Region, BucketName, S3CompatibleHost, Filename } = $scope.formValues;

      if (restoreFormType === $scope.RESTORE_FORM_TYPES.S3) {
        const payload = {
          accessKeyID: AccessKeyId,
          secretAccessKey: SecretAccessKey,
          region: Region,
          bucketName: BucketName,
          s3CompatibleHost: S3CompatibleHost,
          filename: Filename,
          password: Password,
        };

        return restoreAndRefresh(() => BackupService.restoreFromS3(payload, SetupToken));
      }

      return restoreAndRefresh(() => BackupService.uploadBackup(BackupFile, Password, SetupToken));
    }

    async function restoreAndRefresh(restoreAsyncFn) {
      $scope.state.backupInProgress = true;

      try {
        await restoreAsyncFn();
      } catch (err) {
        if (!handleError(err)) {
          Notifications.error('Failure', err, 'Unable to restore the backup');
        }
        $scope.state.backupInProgress = false;

        return;
      }

      try {
        await waitPortainerRestart();
        Notifications.success('Success', 'The backup has successfully been restored');
        $state.go('portainer.auth');
      } catch (err) {
        handleError(err);
        Notifications.error('Failure', err, 'Unable to check for status');
        await wait(2);
        location.reload();
      }

      $scope.state.backupInProgress = false;
    }

    async function waitPortainerRestart() {
      for (let i = 0; i < 10; i++) {
        await wait(5);
        try {
          const status = await StatusService.status();
          if (status && status.Version) {
            return;
          }
        } catch (e) {
          // pass
        }
      }
      throw new Error('Timeout to wait for Portainer restarting');
    }
  },
]);

function wait(seconds = 0) {
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

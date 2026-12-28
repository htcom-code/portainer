export interface BackupS3Model {
  cronRule: string;
  accessKeyID: string;
  /** Empty keeps the saved one */
  secretAccessKey: string;
  region: string;
  bucketName: string;
  prefix: string;
  /** Empty keeps the saved one */
  password: string;
  s3CompatibleHost: string;
  retention: number;
}

/** The secrets are never returned, only whether they are saved */
export interface BackupS3Response
  extends Omit<BackupS3Model, 'secretAccessKey' | 'password'> {
  hasSecretAccessKey: boolean;
  hasPassword: boolean;
}

export interface BackupS3Settings extends BackupS3Model {
  scheduleAutomaticBackup: boolean;
}

export interface BackupFileSettings {
  passwordProtect: boolean;
  password: string;
}

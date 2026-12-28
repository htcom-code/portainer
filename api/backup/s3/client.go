package s3

import (
	"cmp"
	"context"
	"io"

	portainer "github.com/portainer/portainer/api"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
)

const defaultRegion = "us-east-1"

func newClient(settings *portainer.S3BackupSettings) *awss3.Client {
	config := aws.Config{
		Region:      cmp.Or(settings.Region, defaultRegion),
		Credentials: credentials.NewStaticCredentialsProvider(settings.AccessKeyID, settings.SecretAccessKey, ""),
		// Compatible services do not all know the checksums that the SDK adds
		// otherwise. The signature covers the content anyway.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}

	return awss3.NewFromConfig(config, func(o *awss3.Options) {
		if settings.S3CompatibleHost != "" {
			// Compatible services rarely have a host name for each bucket
			o.BaseEndpoint = aws.String(settings.S3CompatibleHost)
			o.UsePathStyle = true
		}
	})
}

func upload(ctx context.Context, client *awss3.Client, bucket, key string, content io.ReadSeeker, size int64, digest string) error {
	_, err := client.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:        aws.String(bucket),
		Key:           aws.String(key),
		Body:          content,
		ContentLength: aws.Int64(size),
		ContentType:   aws.String("application/octet-stream"),
		Metadata:      map[string]string{"sha256": digest},
	})

	return err
}

func list(ctx context.Context, client *awss3.Client, bucket, prefix string) ([]string, error) {
	var keys []string

	pages := awss3.NewListObjectsV2Paginator(client, &awss3.ListObjectsV2Input{
		Bucket: aws.String(bucket),
		Prefix: aws.String(prefix),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}

		for _, object := range page.Contents {
			keys = append(keys, aws.ToString(object.Key))
		}
	}

	return keys, nil
}

func remove(ctx context.Context, client *awss3.Client, bucket, key string) error {
	_, err := client.DeleteObject(ctx, &awss3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})

	return err
}

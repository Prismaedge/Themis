import { CreateBucketCommand, S3Client } from '@aws-sdk/client-s3'

for (const name of ['ATLAS_S3_ENDPOINT', 'ATLAS_S3_ACCESS_KEY', 'ATLAS_S3_SECRET_KEY']) {
  if (!process.env[name]) throw new Error(`${name} is required`)
}
const buckets = (process.env.ATLAS_S3_BUCKETS || process.env.ATLAS_S3_BUCKET || '').split(',').map((value) => value.trim()).filter(Boolean)
if (!buckets.length) throw new Error('ATLAS_S3_BUCKETS or ATLAS_S3_BUCKET is required')
const client = new S3Client({
  endpoint: process.env.ATLAS_S3_ENDPOINT,
  region: process.env.ATLAS_S3_REGION || 'us-east-1', forcePathStyle: true,
  credentials: { accessKeyId: process.env.ATLAS_S3_ACCESS_KEY, secretAccessKey: process.env.ATLAS_S3_SECRET_KEY },
})
for (const bucket of buckets) {
  try {
    await client.send(new CreateBucketCommand({ Bucket: bucket }))
    console.log(JSON.stringify({ event: 's3_bucket_created', bucket }))
  } catch (error) {
    if (['BucketAlreadyExists', 'BucketAlreadyOwnedByYou'].includes(error?.name)) {
      console.log(JSON.stringify({ event: 's3_bucket_ready', bucket }))
      continue
    }
    throw error
  }
}

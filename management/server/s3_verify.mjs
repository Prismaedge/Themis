import { DeleteObjectCommand, GetObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3'

const client = new S3Client({
  endpoint: process.env.THEMIS_S3_ENDPOINT,
  region: process.env.THEMIS_S3_REGION || 'us-east-1', forcePathStyle: true,
  credentials: { accessKeyId: process.env.THEMIS_S3_ACCESS_KEY, secretAccessKey: process.env.THEMIS_S3_SECRET_KEY },
})
const buckets = (process.env.THEMIS_S3_BUCKETS || process.env.THEMIS_S3_BUCKET || '').split(',').map((value) => value.trim()).filter(Boolean)
const expected = JSON.stringify({ check: 'themis-supabase-enablement', sensitive_data: false })
for (const bucket of buckets) {
  const key = 'healthchecks/enablement.json'
  try {
    await client.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: expected, ContentType: 'application/json' }))
    const result = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }))
    const actual = await result.Body.transformToString()
    if (actual !== expected) throw new Error('S3 verification payload mismatch')
    console.log(JSON.stringify({ event: 's3_write_read_verified', bucket }))
  } finally {
    await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: key }))
  }
}
console.log(JSON.stringify({ event: 's3_verification_cleanup_complete', buckets: buckets.length }))

---
"@firstdataunion/sentrook-openclaw": patch
---

A destination grant written as a storage bucket, `s3://my-bucket` or `gs://my-bucket`, is now stored as the host the
bucket is served on (`my-bucket.s3.amazonaws.com`, `my-bucket.storage.googleapis.com`) and says so, instead of being
refused. With the current scan service it covers copies into that bucket (`aws s3 cp`, `aws s3 sync`, `gsutil cp`), and
never another bucket. A prefix inside the bucket (`s3://my-bucket/exports/`) is refused with the host to write.

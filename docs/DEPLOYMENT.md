# FX1 SHADOWCORE Deployment

## Primary: Railway

Railway builds the Dockerfile and runs the persistent Express server.

1. Create a Railway project and service connected to this repository.
2. Attach a persistent volume mounted at `/data`.
3. Configure the production environment variables:
   - NODE_ENV=production
   - FX1_DATA_DIR=/data
   - FX1_SESSION_SECRET=<stable random secret, at least 32 characters>
   - FX1_OWNER_ID=<ID of the existing enabled owner administrator>
   - PORT=<provided by Railway>
4. Configure optional AI provider keys in Railway's secret variables.
5. Deploy only after the existing validated production state has been migrated.

IMPORTANT:
The production store deliberately refuses to initialize an empty volume.
It requires the existing state.json and audit.jsonl, a valid enabled owner
administrator, secure file permissions, and a usable flock implementation.

Do not create an empty production volume and expect the application to
bootstrap itself. Do not overwrite an existing production store.

Mount the persistent volume at /data. Back up state.json and audit.jsonl
before migration or upgrades. Keep the session secret stable across deploys.

Health endpoints:
- /livez
- /readyz

## Docker

Build:

    docker build -t fx1-shadowcore .

Run only after mounting a correctly initialized production data directory
and supplying the required secrets:

    docker run --rm -p 3000:3000 \
      -v /absolute/path/to/validated-data:/data \
      -e NODE_ENV=production \
      -e FX1_DATA_DIR=/data \
      -e FX1_SESSION_SECRET \
      -e FX1_OWNER_ID \
      fx1-shadowcore

Do not put secrets in the Dockerfile or image.

## GitHub Actions

ci.yml runs the frontend build, Node test suite, and Docker image build
on pushes and pull requests.

railway-deploy.yml is a manual deployment workflow. Configure:
- Repository secret RAILWAY_TOKEN
- Repository variable RAILWAY_SERVICE

The Railway project must already have its persistent volume and production
environment configured.

## Vercel: frontend with Railway API backend

Vercel hosts the built frontend. Railway remains the API and persistent
state backend.

After Railway has a verified public domain, generate vercel.json:

    bun scripts/configure-vercel.mjs https://YOUR-SERVICE.up.railway.app

Then deploy the frontend through Vercel.

The generated configuration proxies all /api/* routes to Railway,
including authentication, wallet, Brain, Ears, admin and worker APIs.
It also proxies readiness endpoints.

Do not deploy the Express server as a Vercel serverless function.
This application's persistent state and process supervisor require
the Railway/Docker runtime.

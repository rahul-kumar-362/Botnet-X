# Build and test

From the repository root use a Python 3.12 virtual environment with requirements.txt installed, Node 22.12 or later and npm.

~~~sh
npm --prefix web ci
npm --prefix web run build
python -m unittest discover -s tests -v
python run.py --no-browser
~~~

The PostgreSQL test requires BX_TEST_DATABASE_URL pointing at a disposable blank PostgreSQL database. It writes fixture data. All other store tests use temporary directories. The UI uses local font packages. For development, run the backend and start the Vite dev server using npm --prefix web run dev. Use localhost and keep both services private.

For browser regression testing start a disposable local instance on port 8765 with fresh state and no active model. Install Playwright separately and use its Chromium or set BX_CHROME to a Chromium executable. From another shell in the same working directory run:

~~~sh
python -m pip install playwright
python -m playwright install chromium
python capture.py --zeek examples/connections.ndjson
python scripts/ui_test.py
~~~

The test writes to the replay workspace and expects an empty live workspace. It checks review actions, responsive navigation, permissions, replay and audit history.

## Public sample site or offline file

~~~sh
npm --prefix web ci
npm --prefix web run demo
python scripts/standalone.py
~~~

Open web/dist-demo/Botnet-X-Demo.html directly in a current desktop browser. The demo uses generated sample data. Closing or reloading it clears decisions. The full console requires the separate production build in web/dist.

To publish only the example workspace, use a static host with project root web, build command npm ci && npm run demo and output directory dist-demo. For example, these settings work with a Git-linked Cloudflare Pages project. A host account and its terms are separate from this software. Never publish the repository root, secret keys, or the private API. No public deployment is required for local use.

## Project map

| Path | Responsibility |
| --- | --- |
| core/detector.py, core/engine.py | Input validation, rules, model integration and cross-host signals |
| core/store.py | SQLAlchemy schema, deduplication, audit and incident transitions |
| core/model.py, train.py, eval/ | Training, candidate management, explanations and experiments |
| service.py, capture.py | Role-gated API and independent local collector |
| web/src/ | React interface and offline fixtures |
| tests/, scripts/ui_test.py | Regression tests |

The first release deliberately uses single-process ingestion and periodic refresh. Horizontal scaling, queues, distributed tracing, automated schema upgrades, independent penetration review and long-duration field trials remain open. Do not add server workers without sharing correlation state and coordinating writes.

## Optional GitHub Pages demo

1. In [Settings → Pages](https://github.com/rahul-kumar-362/Botnet-X/settings/pages), choose GitHub Actions as the build source.
2. Open [Publish sample dashboard](https://github.com/rahul-kumar-362/Botnet-X/actions/workflows/demo.yml), select Run workflow and choose main.
3. Open the deployment URL shown by the completed job. Confirm the label is Demo mode. Repeat the manual workflow to refresh the published version.

The workflow builds only web/dist-demo and does not start the API, publish training data or require a cloud API key. Normal commits do not republish the site.

# 0001. Rust and TypeScript in one repository

Axum and Tokio serve the Rust API. SQLx applies versioned migrations to PostgreSQL before the listener starts. A single application image serves the built Vite app and API on the same origin. Cargo and pnpm lock their dependencies independently.

Rust owns the OpenAPI schema. The web client uses types generated from that schema, and CI checks both generated files for drift. The web bundle includes its runtime assets so a self-hosted installation needs only the app and database at runtime.

As the workspace grows, organize React navigation and UI by product area. Keep permissions, check results, and evidence behind the generated API. Revisit server rendering when a public Trust Center needs crawlable pages or separate hosting.

Keep evidence formats versioned and documented independently of HTTP and database schemas. The offline verification command uses the same Rust approval rule as the API.

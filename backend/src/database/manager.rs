use crate::config::settings::{DatabaseConfig, Environment};
use crate::database::pool::{
    check_database_health, create_pool_with_search_path, sanitize_db_url, DatabaseHealth,
};
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, RwLock};
use tokio::task::JoinHandle;

pub struct DatabaseManager {
    config: DatabaseConfig,
    env_mode: Environment,
    search_path: Option<String>,
    pool: RwLock<Option<PgPool>>,
    is_connecting: AtomicBool,
    shutdown_flag: AtomicBool,
    shutdown_notify: Notify,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl DatabaseManager {
    pub async fn new(config: DatabaseConfig) -> Arc<Self> {
        Self::new_with_options(config, Environment::Development, None).await
    }

    pub async fn new_with_env(config: DatabaseConfig, env_mode: Environment) -> Arc<Self> {
        Self::new_with_options(config, env_mode, None).await
    }

    pub async fn new_with_options(
        config: DatabaseConfig,
        env_mode: Environment,
        search_path: Option<String>,
    ) -> Arc<Self> {
        let manager = Arc::new(Self {
            config: config.clone(),
            env_mode,
            search_path,
            pool: RwLock::new(None),
            is_connecting: AtomicBool::new(false),
            shutdown_flag: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            worker_handle: Mutex::new(None),
        });

        // Attempt initial connection synchronously
        manager.try_connect().await;

        // Spawn a background resilience loop that periodically pings or reconnects
        let worker = Arc::clone(&manager);
        let handle = tokio::spawn(async move {
            worker.run_reconnect_loop().await;
        });

        {
            let mut guard = manager.worker_handle.lock().await;
            *guard = Some(handle);
        }

        manager
    }

    pub async fn get_pool(&self) -> Option<PgPool> {
        if self.shutdown_flag.load(Ordering::SeqCst) {
            return None;
        }
        self.pool.read().await.clone()
    }

    pub async fn try_connect(&self) -> bool {
        if self.shutdown_flag.load(Ordering::SeqCst) {
            return false;
        }
        if self.is_connecting.swap(true, Ordering::SeqCst) {
            return false; // Reconnection already in progress
        }

        tracing::info!(
            "DatabaseManager: probing runtime connection to {}",
            sanitize_db_url(&self.config.url)
        );

        // Establish runtime connection pool for least-privilege DML user
        let connected =
            match create_pool_with_search_path(&self.config, self.search_path.as_deref()).await {
                Ok(new_pool) => {
                    if self.shutdown_flag.load(Ordering::SeqCst) {
                        new_pool.close().await;
                        false
                    } else {
                        tracing::info!(
                        "DatabaseManager: runtime pool connected successfully as application user."
                    );
                        let mut pool_guard = self.pool.write().await;
                        *pool_guard = Some(new_pool);
                        true
                    }
                }
                Err(_) => {
                    tracing::warn!(
                    "DatabaseManager: connection attempt failed for {}. Will retry in background.",
                    sanitize_db_url(&self.config.url)
                );
                    let mut pool_guard = self.pool.write().await;
                    *pool_guard = None;
                    false
                }
            };

        self.is_connecting.store(false, Ordering::SeqCst);
        connected
    }

    pub async fn check_health(&self) -> (bool, Option<DatabaseHealth>, Option<String>) {
        let pool_opt = self.get_pool().await;
        match pool_opt {
            Some(pool) => {
                let health = check_database_health(&pool, self.env_mode).await;
                if health.status == "healthy" {
                    (true, Some(health), None)
                } else {
                    tracing::warn!("Database health probe failed: {}", health.status);
                    let mut guard = self.pool.write().await;
                    if let Some(old_pool) = guard.take() {
                        old_pool.close().await;
                    }
                    (false, Some(health.clone()), Some(health.status))
                }
            }
            None => (
                false,
                None,
                Some("PostgreSQL connection not established (offline or unreachable)".to_string()),
            ),
        }
    }

    /// Stops the background reconnect loop, awaits its completion, and closes any open pool.
    pub async fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();

        let handle_opt = {
            let mut guard = self.worker_handle.lock().await;
            guard.take()
        };
        if let Some(handle) = handle_opt {
            let _ = handle.await;
        }

        let pool_opt = {
            let mut guard = self.pool.write().await;
            guard.take()
        };
        if let Some(pool) = pool_opt {
            pool.close().await;
        }
    }

    async fn run_reconnect_loop(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = self.shutdown_notify.notified() => {
                    break;
                }
                _ = interval.tick() => {}
            }

            if self.shutdown_flag.load(Ordering::SeqCst) {
                break;
            }

            let is_connected = {
                let guard = self.pool.read().await;
                guard.is_some()
            };

            if !is_connected {
                tracing::debug!("DatabaseManager: disconnected. Attempting auto-reconnection...");
                self.try_connect().await;
            } else if let Some(pool) = self.get_pool().await {
                if let Err(err) = sqlx::query("SELECT 1").execute(&pool).await {
                    tracing::warn!(
                        "DatabaseManager: live ping failed: {}. Marking as disconnected.",
                        err
                    );
                    let mut guard = self.pool.write().await;
                    if let Some(old_pool) = guard.take() {
                        old_pool.close().await;
                    }
                }
            }
        }
    }
}

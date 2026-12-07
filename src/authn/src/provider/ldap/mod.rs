//! Corporate directory search-and-bind proof verification.
use crate::provider::ProviderError;
use crate::{ExternalIdentity, LdapAuthnProperties};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ldap3::{ldap_escape, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions};
use serde_json::json;
use std::collections::BTreeMap;
#[derive(Clone)]
pub(crate) struct LdapProvider {
    pub(crate) config: LdapAuthnProperties,
}
impl LdapProvider {
    pub(crate) fn new(config: LdapAuthnProperties) -> anyhow::Result<Self> {
        config.validate()?;
        if ldap3::parse_filter(config.user_filter.replace("{login}", "user")).is_err() {
            anyhow::bail!("authn.federation.ldap.user_filter is not a valid LDAP search filter");
        }
        Ok(Self { config })
    }
    pub(crate) async fn authenticate(
        &self,
        login: &str,
        password: &str,
    ) -> Result<ExternalIdentity, ProviderError> {
        let login = login.trim();
        if login.is_empty()
            || login.len() > 256
            || login.chars().any(char::is_control)
            || password.is_empty()
            || password.len() > 4096
        {
            return Err(ProviderError::InvalidCredentials("invalid credentials"));
        }
        tokio::time::timeout(self.config.request_timeout, self.bind_user(login, password))
            .await
            .map_err(|_| ProviderError::Unavailable("LDAP authentication timed out"))?
    }

    async fn bind_user(
        &self,
        login: &str,
        password: &str,
    ) -> Result<ExternalIdentity, ProviderError> {
        let config = &self.config;
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(config.connect_timeout)
            .set_starttls(config.start_tls);
        if let Some(tls) = authguard_common::utils::tls::client_config(config.tls.as_ref())
            .map_err(|_| ProviderError::InvalidConfiguration("invalid LDAP TLS trust"))?
        {
            settings = settings.set_config(tls);
        }
        let (connection, mut ldap) = LdapConnAsync::with_settings(settings, &config.url)
            .await
            .map_err(|_| ProviderError::Unavailable("LDAP authentication is unavailable"))?;
        ldap3::drive!(connection);
        let result = async {
            ldap.simple_bind(&config.bind_dn, &config.bind_password)
                .await
                .and_then(ldap3::LdapResult::success)
                .map_err(|_| ProviderError::Unavailable("LDAP directory search is unavailable"))?;
            let filter = config.user_filter.replace("{login}", &ldap_escape(login));
            let attrs = [&config.subject_attribute, &config.display_name_attribute]
                .into_iter()
                .chain(config.attribute_mapping.values())
                .filter(|s| !s.is_empty())
                .map(String::as_str)
                .collect::<Vec<_>>();
            let ldap3::SearchResult(entries, status) = ldap
                .with_search_options(SearchOptions::new().sizelimit(2))
                .search(&config.base_dn, Scope::Subtree, &filter, attrs)
                .await
                .map_err(|_| ProviderError::Unavailable("LDAP directory search is unavailable"))?;
            if entries.len() != 1 {
                return Err(ProviderError::InvalidCredentials("invalid credentials"));
            }
            if !status.refs.is_empty() {
                return Err(ProviderError::Unavailable("LDAP referrals are not supported"));
            }
            status
                .success()
                .map_err(|_| ProviderError::Unavailable("LDAP directory search is unavailable"))?;
            let entry = std::panic::catch_unwind(|| {
                SearchEntry::construct(entries.into_iter().next().expect("one LDAP entry"))
            })
            .map_err(|_| ProviderError::Unavailable("LDAP directory response is invalid"))?;
            if entry.dn.is_empty() {
                return Err(ProviderError::InvalidCredentials("invalid credentials"));
            }
            let subject = Self::subject(&entry, &config.subject_attribute)
                .ok_or(ProviderError::Unavailable("LDAP stable subject is unavailable"))?;
            ldap.simple_bind(&entry.dn, password)
                .await
                .map_err(|_| ProviderError::Unavailable("LDAP authentication is unavailable"))?
                .success()
                .map_err(|_| ProviderError::InvalidCredentials("invalid credentials"))?;
            let groups = self.groups(&mut ldap, &entry.dn).await?;
            let name = Self::attribute(&entry, &config.display_name_attribute).unwrap_or(login);
            let mut claims = BTreeMap::from([
                ("display_name".to_string(), json!(name)),
                ("username".to_string(), json!(login)),
            ]);
            claims.insert("authguard_external_group_ids".into(), json!(groups));
            for (name, attribute) in &config.attribute_mapping {
                if let Some(value) = Self::attribute(&entry, attribute) {
                    claims.insert(name.clone(), json!(value));
                }
            }
            Ok(ExternalIdentity {
                provider: "ldap".into(),
                issuer: config.issuer().to_string(),
                subject,
                claims,
            })
        }
        .await;
        let _ = ldap.unbind().await;
        result
    }

    async fn groups(&self, ldap: &mut ldap3::Ldap, dn: &str) -> Result<Vec<String>, ProviderError> {
        let config = &self.config;
        let mut groups = Vec::new();
        if !config.group_filter.is_empty() {
            ldap.simple_bind(&config.bind_dn, &config.bind_password)
                .await
                .and_then(ldap3::LdapResult::success)
                .map_err(|_| ProviderError::Unavailable("LDAP group search is unavailable"))?;
            let filter = config.group_filter.replace("{dn}", &ldap_escape(dn));
            let base = if config.group_search_base.is_empty() {
                &config.base_dn
            } else {
                &config.group_search_base
            };
            let ldap3::SearchResult(entries, status) = ldap
                .with_search_options(SearchOptions::new().sizelimit(128))
                .search(base, Scope::Subtree, &filter, vec![config.subject_attribute.as_str()])
                .await
                .map_err(|_| ProviderError::Unavailable("LDAP group search is unavailable"))?;
            if !status.refs.is_empty() {
                return Err(ProviderError::Unavailable("LDAP referrals are not supported"));
            }
            status
                .success()
                .map_err(|_| ProviderError::Unavailable("LDAP group search is incomplete"))?;
            for group in entries {
                let group = std::panic::catch_unwind(|| SearchEntry::construct(group))
                    .map_err(|_| ProviderError::Unavailable("LDAP group response is invalid"))?;
                groups
                    .push(Self::subject(&group, &config.subject_attribute).ok_or(
                        ProviderError::Unavailable("LDAP stable group ID is unavailable"),
                    )?);
            }
        }
        Ok(groups)
    }

    fn attribute<'a>(entry: &'a SearchEntry, name: &str) -> Option<&'a str> {
        entry
            .attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, values)| (values.len() == 1).then(|| values[0].as_str()))
            .filter(|value| !value.trim().is_empty())
    }

    pub(crate) fn subject(entry: &SearchEntry, name: &str) -> Option<String> {
        Self::attribute(entry, name).map(str::to_string).or_else(|| {
            entry.bin_attrs.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).and_then(
                |(_, values)| {
                    (values.len() == 1 && !values[0].is_empty())
                        .then(|| URL_SAFE_NO_PAD.encode(&values[0]))
                },
            )
        })
    }
}

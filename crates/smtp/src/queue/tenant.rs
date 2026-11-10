/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::{ArchivedMessage, FROM_UNAUTHENTICATED, FROM_UNAUTHENTICATED_DMARC, Message};
use common::Server;
use trc::AddContext;
use utils::DomainPart;

impl Message {
    pub fn has_tenant(&self, tenant_id: u32) -> bool {
        self.tenant_ids.binary_search(&tenant_id).is_ok()
    }

    pub(crate) async fn assign_tenants(&mut self, server: &Server, span_id: u64) {
        if !server.is_enterprise_edition() {
            return;
        }

        self.tenant_ids = match self.owner_tenant(server).await {
            Ok(tenant_id) => tenant_id.into_iter().collect(),
            Err(err) => {
                trc::error!(
                    err.span_id(span_id)
                        .caused_by(trc::location!())
                        .details("Failed to resolve the tenant of a queued message")
                );
                Box::default()
            }
        };
    }

    async fn owner_tenant(&self, server: &Server) -> trc::Result<Option<u32>> {
        if self.flags & (FROM_UNAUTHENTICATED | FROM_UNAUTHENTICATED_DMARC) == 0 {
            let domain = self.return_path.domain_part();
            if !domain.is_empty()
                && let Some(tenant_id) = server
                    .domain(domain)
                    .await?
                    .and_then(|domain| domain.id_tenant)
            {
                return Ok(Some(tenant_id));
            }
        }

        let mut owner = None;
        let mut last_domain = None;
        for domain in self.recipients.iter().map(|rcpt| rcpt.domain_part()) {
            if last_domain.replace(domain) == Some(domain) {
                continue;
            }
            let tenant_id = server
                .domain(domain)
                .await?
                .and_then(|domain| domain.id_tenant);
            match (owner, tenant_id) {
                (_, None) => {}
                (None, tenant_id) => owner = tenant_id,
                (Some(owner_id), Some(tenant_id)) if owner_id == tenant_id => {}
                (Some(_), Some(_)) => return Ok(None),
            }
        }
        Ok(owner)
    }

    /// The recipients a tenant may see and change, one flag per recipient, or
    /// `None` when the tenant sent the message and may act on all of them.
    pub async fn tenant_recipients(
        &self,
        server: &Server,
        tenant_id: u32,
    ) -> trc::Result<Option<Vec<bool>>> {
        tenant_recipients(
            server,
            tenant_id,
            self.flags,
            &self.return_path,
            self.recipients.iter().map(|rcpt| rcpt.domain_part()),
        )
        .await
    }
}

impl ArchivedMessage {
    pub fn has_tenant(&self, tenant_id: u32) -> bool {
        self.tenant_ids.iter().any(|id| id.to_native() == tenant_id)
    }

    pub async fn tenant_recipients(
        &self,
        server: &Server,
        tenant_id: u32,
    ) -> trc::Result<Option<Vec<bool>>> {
        tenant_recipients(
            server,
            tenant_id,
            self.flags.to_native(),
            &self.return_path,
            self.recipients.iter().map(|rcpt| rcpt.domain_part()),
        )
        .await
    }
}

async fn tenant_recipients<'x>(
    server: &Server,
    tenant_id: u32,
    flags: u64,
    return_path: &str,
    recipient_domains: impl Iterator<Item = &'x str>,
) -> trc::Result<Option<Vec<bool>>> {
    let is_tenant_domain = async |domain: &str| {
        server
            .domain(domain)
            .await
            .caused_by(trc::location!())
            .map(|domain| domain.is_some_and(|domain| domain.id_tenant == Some(tenant_id)))
    };

    if flags & (FROM_UNAUTHENTICATED | FROM_UNAUTHENTICATED_DMARC) == 0
        && let Some(domain) = return_path.try_domain_part()
        && is_tenant_domain(domain).await?
    {
        return Ok(None);
    }

    let mut recipients = Vec::new();
    for domain in recipient_domains {
        recipients.push(is_tenant_domain(domain).await?);
    }
    Ok(Some(recipients))
}

use futures::StreamExt;
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};
use rtnetlink::packet_route::route::{RouteAttribute, RouteHeader};
use rtnetlink::{Handle, RouteMessageBuilder};
use std::net::Ipv4Addr;

pub(super) async fn delete_all_veths(handle: &Handle) {
    let mut links = handle.link().get().execute();
    while let Some(link_res) = links.next().await {
        if let Ok(link) = link_res
            && link.attributes.iter().any(|attr| {
                if let LinkAttribute::IfName(name) = attr
                    && is_nullnet_veth(name)
                {
                    true
                } else {
                    false
                }
            })
        {
            let _ = delete_link(handle, link).await;
        }
    }
}

pub(super) fn is_nullnet_veth(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("veth-") else {
        return false;
    };
    let Some(id) = suffix
        .strip_suffix("-s")
        .or_else(|| suffix.strip_suffix("-c"))
    else {
        return false;
    };
    id.parse::<u32>().is_ok_and(|value| value.to_string() == id)
}

/// Output-interface index of the lowest-metric IPv4 default route (main table).
pub(super) async fn default_route_oif(handle: &Handle) -> Option<u32> {
    let route_msg = RouteMessageBuilder::<Ipv4Addr>::new().build();
    let mut routes = handle.route().get(route_msg).execute();
    let mut best: Option<(u32, u32)> = None; // (oif, metric)
    while let Some(route) = routes.next().await {
        let Ok(route) = route else { continue };
        // default route: zero-length destination prefix in the main table
        if route.header.destination_prefix_length != 0
            || route.header.table != RouteHeader::RT_TABLE_MAIN
        {
            continue;
        }
        let mut oif = None;
        let mut metric = 0;
        for attr in &route.attributes {
            match attr {
                RouteAttribute::Oif(index) => oif = Some(*index),
                RouteAttribute::Priority(p) => metric = *p,
                _ => {}
            }
        }
        if let Some(oif) = oif
            && best.is_none_or(|(_, best_metric)| metric < best_metric)
        {
            best = Some((oif, metric));
        }
    }
    best.map(|(oif, _)| oif)
}

// helpers -----------------------------------------------------------------------------------------

pub(super) async fn get_link_by_name(handle: &Handle, name: &str) -> Result<LinkMessage, Error> {
    let link = handle
        .link()
        .get()
        .match_name(name.to_string())
        .execute()
        .next()
        .await
        .ok_or(format!("Failed to find device {name}"))
        .handle_err(location!())?
        .handle_err(location!())?;

    Ok(link)
}

pub(super) async fn delete_link(handle: &Handle, link: LinkMessage) -> Result<(), Error> {
    handle
        .link()
        .del(link.header.index)
        .execute()
        .await
        .handle_err(location!())?;

    Ok(())
}

#[cfg(test)]
mod ownership_tests {
    use super::is_nullnet_veth;

    #[test]
    fn startup_preserves_docker_and_unrelated_veths() {
        for name in [
            "veth0a3f12",
            "veth-101",
            "veth-101p",
            "veth123456",
            "veth-custom",
            "veth-12-backup",
            "veth-01",
            "veth-+1",
            "veth-",
        ] {
            assert!(!is_nullnet_veth(name), "{name}");
        }
        for name in ["veth-101-s", "veth-101-c"] {
            assert!(is_nullnet_veth(name), "{name}");
        }
    }
}

pub(super) fn link_name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|a| match a {
        LinkAttribute::IfName(name) => Some(name.as_str()),
        _ => None,
    })
}

pub(super) async fn add_link_echo(
    handle: &Handle,
    link: LinkMessage,
) -> Result<LinkMessage, rtnetlink::Error> {
    use rtnetlink::packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_ECHO, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage,
        NetlinkPayload,
    };
    use rtnetlink::packet_route::RouteNetlinkMessage;
    let name = link_name(&link).map(str::to_owned);
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::NewLink(link));
    request.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO;
    let mut replies = handle.clone().request(request)?;
    let mut created = None;
    while let Some(reply) = replies.next().await {
        match reply.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                created = Some(link)
            }
            NetlinkPayload::Error(error) if error.code.is_some() => {
                return Err(rtnetlink::Error::NetlinkError(error));
            }
            _ => {}
        }
    }
    if let Some(link) = created.filter(|link| link.header.index != 0) {
        return Ok(link);
    }
    // VXLAN creation can ACK without echoing its interface record.
    let mut lookup = handle
        .link()
        .get()
        .match_name(name.ok_or(rtnetlink::Error::RequestFailed)?)
        .execute();
    lookup.next().await.ok_or(rtnetlink::Error::RequestFailed)?
}

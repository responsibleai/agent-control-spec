// Copyright (c) Microsoft. All rights reserved.

//! The Agent Hooks 0.8 binding behind [`crate::ActivatedPolicy::register_hooks`].

mod hooks_v08;
pub(crate) use hooks_v08::register_hooks;

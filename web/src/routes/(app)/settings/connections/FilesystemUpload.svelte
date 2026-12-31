<!-- Settings → Connections: an analyst or admin uploads a filesystem archive (Story 7.2), which becomes software; a refusal shows its reason and the file stays. -->
<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import InlineError from '$lib/design/InlineError.svelte';
	import { errorMessage } from '$lib/envelope';
	import { uploads as words } from '$lib/messages/connections';
	import {
		limitWords,
		loadUploadLimit,
		refreshSoftware,
		uploadFilesystem,
		uploadLimitKey,
		type UploadInput
	} from './filesystem-upload';

	const queryClient = useQueryClient();
	const limit = createQuery(() => ({
		queryKey: uploadLimitKey,
		queryFn: () => loadUploadLimit(globalThis.fetch)
	}));
	let files = $state<FileList | undefined>();
	let name = $state('');
	let version = $state('');
	let form = $state<HTMLFormElement>();
	const upload = createMutation(() => ({
		mutationFn: (input: UploadInput) => uploadFilesystem(input, limit.data, globalThis.fetch),
		onSuccess: () => {
			form?.reset();
			name = '';
			version = '';
			return refreshSoftware(queryClient);
		}
	}));

	const field = 'rounded-sm border border-input bg-background px-3 py-2 text-14';
	const label = 'text-14 font-medium';
	const quiet = 'w-fit rounded-sm border border-input px-3 py-1.5 text-14 font-medium';
</script>

<section
	aria-labelledby="filesystem-upload-title"
	class="flex flex-col gap-4"
	data-filesystem-upload
>
	<h3 id="filesystem-upload-title" class="text-20 font-semibold">{words.title}</h3>
	<p class="text-14 text-text-2">{words.summary}</p>
	<form
		bind:this={form}
		class="flex max-w-xl flex-col gap-4"
		aria-busy={upload.isPending}
		onsubmit={(event) => {
			event.preventDefault();
			const file = files?.[0];
			if (file && !upload.isPending) upload.mutate({ file, name, version });
		}}
	>
		<div class="flex flex-col gap-1">
			<label for="filesystem-file" class={label}>{words.file}</label>
			<input
				id="filesystem-file"
				type="file"
				accept=".tar,.tar.gz,.tgz,.zip"
				required
				aria-describedby="filesystem-hint"
				class="max-w-full text-14"
				bind:files
			/>
			<p id="filesystem-hint" class="text-12 text-text-2">
				{words.hint(limit.data === undefined ? undefined : limitWords(limit.data))}
			</p>
		</div>
		<div class="flex flex-col gap-1">
			<label for="filesystem-name" class={label}>{words.name}</label>
			<input
				id="filesystem-name"
				required
				maxlength="200"
				aria-describedby="filesystem-allowed"
				class={field}
				autocomplete="off"
				bind:value={name}
			/>
			<p id="filesystem-allowed" class="text-12 text-text-2">{words.allowed}</p>
		</div>
		<div class="flex flex-col gap-1">
			<label for="filesystem-version" class={label}>{words.version}</label>
			<input
				id="filesystem-version"
				maxlength="100"
				class={field}
				autocomplete="off"
				bind:value={version}
			/>
		</div>
		<button type="submit" class={quiet} disabled={upload.isPending}>
			{upload.isPending ? words.checking : words.upload}
		</button>
	</form>
	{#if upload.error}<InlineError message={errorMessage(upload.error)} />{/if}
	{#if upload.data}
		{@const stored = upload.data}
		<p class="text-14 wrap-anywhere" role="status" data-uploaded>
			{words.done([stored.name, stored.version].filter(Boolean).join(' '), stored.package_count)}
			<!-- eslint-disable svelte/no-navigation-without-resolve -- the path is resolve('/software') with the selection query -->
			<a
				href="{resolve('/software')}?software={encodeURIComponent(stored.artifact_id)}"
				class="font-medium text-forest-ink underline underline-offset-2"
			>
				<!-- eslint-enable svelte/no-navigation-without-resolve -->
				{words.open}
			</a>
		</p>
	{/if}
</section>

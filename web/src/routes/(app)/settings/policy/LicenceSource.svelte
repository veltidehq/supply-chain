<!-- Settings → Policy: the fleet's source of licences (Story 7.2) for every role; an admin chooses the stored SBOM or the image and saves it. -->
<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import InlineError from '$lib/design/InlineError.svelte';
	import Loaded from '$lib/design/Loaded.svelte';
	import { errorMessage } from '$lib/envelope';
	import { ageWords } from '$lib/messages/home';
	import { licenceSource as words, policy } from '$lib/messages/policy';
	import { postureKey } from '$lib/posture/posture';
	import {
		licenceSourceKey,
		loadLicenceSource,
		saveLicenceSource,
		type LicenceSetting,
		type LicenceSource,
		type LicenceSourceInput
	} from './licence-source';

	let { admin }: { admin: boolean } = $props();

	const queryClient = useQueryClient();
	const current = createQuery(() => ({
		queryKey: licenceSourceKey,
		queryFn: () => loadLicenceSource(globalThis.fetch)
	}));
	/** The choice that is not saved yet; none: the saved one. */
	let chosen = $state<LicenceSource | undefined>();
	const save = createMutation(() => ({
		mutationFn: (body: LicenceSourceInput) => saveLicenceSource(body, globalThis.fetch),
		onSuccess: (saved: LicenceSetting) => {
			queryClient.setQueryData(licenceSourceKey, saved);
			chosen = undefined;
			// The other results count at once, and the missing ones wait.
			return Promise.all(
				[postureKey, ['artifacts'], ['artifact']].map((queryKey) =>
					queryClient.invalidateQueries({ queryKey })
				)
			);
		},
		// Another admin's change makes the version stale: read it again for the next save.
		onError: () => queryClient.invalidateQueries({ queryKey: licenceSourceKey })
	}));

	const SOURCES: readonly LicenceSource[] = ['sbom', 'image'];
	const changed = (at: string) => ageWords(Math.max(0, (Date.now() - Date.parse(at)) / 1_000));
</script>

<section
	aria-labelledby="licence-source-title"
	class="flex flex-col gap-4"
	data-licence-source-setting
>
	<h3 id="licence-source-title" class="text-20 font-semibold">{words.title}</h3>
	<p class="text-14 text-text-2">{words.summary}</p>
	<Loaded query={current}>
		{#snippet skeleton()}
			<Skeleton class="h-12 w-full" />
		{/snippet}
		{#snippet children(shown)}
			{#if admin}
				<form
					class="flex flex-col gap-3"
					aria-busy={save.isPending}
					onsubmit={(event) => {
						event.preventDefault();
						if (save.isPending) return;
						save.mutate({ version: shown.version, source: chosen ?? shown.source });
					}}
				>
					<fieldset class="flex flex-col gap-2 text-14">
						<legend class="sr-only">{words.title}</legend>
						{#each SOURCES as source (source)}
							<label class="flex items-start gap-2">
								<input
									type="radio"
									name="licence-source"
									value={source}
									checked={(chosen ?? shown.source) === source}
									class="mt-1"
									onchange={() => (chosen = source)}
								/>
								<span>{words[source]}</span>
							</label>
						{/each}
					</fieldset>
					<button
						type="submit"
						class="w-fit rounded-sm border border-input px-3 py-1.5 text-14 font-medium"
						disabled={save.isPending}
					>
						{save.isPending ? words.saving : words.save}
					</button>
				</form>
			{:else}
				<p class="text-14">{words[shown.source]}</p>
				<p class="text-14 text-text-2">{words.readOnly}</p>
			{/if}
			{#if shown.version > 0}
				<p class="text-13 text-text-3">
					{policy.version(
						shown.version,
						shown.changed_at && changed(shown.changed_at),
						shown.changed_by
					)}
				</p>
			{/if}
			{#if save.error}<InlineError message={errorMessage(save.error)} />{/if}
		{/snippet}
	</Loaded>
</section>

<!-- Settings → Policy: the one licence policy of the fleet (Story 7.3). An admin edits the two lists and the two treatments and saves them together; other roles read them. -->
<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import InlineError from '$lib/design/InlineError.svelte';
	import Loaded from '$lib/design/Loaded.svelte';
	import { ApiError, errorMessage } from '$lib/envelope';
	import { ageWords } from '$lib/messages/home';
	import { licencePolicy as words, policy } from '$lib/messages/policy';
	import { postureKey } from '$lib/posture/posture';
	import {
		TREATMENTS,
		draftOf,
		inputOf,
		licencePolicyKey,
		licenceVersionsKey,
		loadLicencePolicy,
		saveLicencePolicy,
		type Draft,
		type LicencePolicy,
		type LicencePolicyInput
	} from './licence-policy';
	import LicencePolicyHistory from './LicencePolicyHistory.svelte';
	import LicencePolicyRules from './LicencePolicyRules.svelte';

	let { admin }: { admin: boolean } = $props();

	const queryClient = useQueryClient();
	const current = createQuery(() => ({
		queryKey: licencePolicyKey,
		queryFn: () => loadLicencePolicy(globalThis.fetch)
	}));
	/** What is not saved yet, from the version at its first edit: a later version must refuse it one time. */
	let draft = $state<Draft | undefined>();
	let applied = $state(false);
	const save = createMutation(() => ({
		mutationFn: (body: LicencePolicyInput) => saveLicencePolicy(body, globalThis.fetch),
		onSuccess: (saved: LicencePolicy, { version }: LicencePolicyInput) => {
			queryClient.setQueryData(licencePolicyKey, saved);
			draft = undefined;
			applied = saved.version !== version;
			// Each result waits for the new policy.
			return Promise.all(
				[licenceVersionsKey, postureKey, ['artifacts'], ['artifact']].map((queryKey) =>
					queryClient.invalidateQueries({ queryKey })
				)
			);
		},
		onError: async (error) => {
			if (!(error instanceof ApiError) || error.status !== 409) return;
			// Another admin's change: its difference shows below, and the next save replaces it.
			await queryClient.invalidateQueries({ queryKey: ['license-policy'] });
			const version = queryClient.getQueryData<LicencePolicy>(licencePolicyKey)?.version;
			if (draft && version !== undefined) draft.version = version;
		}
	}));

	const edit = (shown: LicencePolicy, part: Partial<Draft>) => {
		applied = false;
		// The reason of a refusal is about the text before this edit.
		if (save.isError) save.reset();
		draft = { ...(draft ?? draftOf(shown)), ...part };
	};
	const changed = (at: string) => ageWords(Math.max(0, (Date.now() - Date.parse(at)) / 1_000));
</script>

<section aria-labelledby="licence-policy-title" class="flex flex-col gap-4" data-licence-policy>
	<h3 id="licence-policy-title" class="text-20 font-semibold">{words.title}</h3>
	<p class="text-14 text-text-2">{words.summary}</p>
	<Loaded query={current}>
		{#snippet skeleton()}
			<div class="flex flex-col gap-3">
				<Skeleton class="h-24 w-full" />
				<Skeleton class="h-24 w-full" />
			</div>
		{/snippet}
		{#snippet children(shown)}
			{#if admin}
				{@const form = draft ?? draftOf(shown)}
				<form
					class="flex flex-col gap-4"
					aria-busy={save.isPending}
					onsubmit={(event) => {
						event.preventDefault();
						if (!save.isPending) save.mutate(inputOf(form));
					}}
				>
					<p id="licence-policy-hint" class="text-13 text-text-2">{words.hint}</p>
					{#each ['allow', 'deny'] as const as list (list)}
						<div class="flex flex-col gap-1">
							<label for="licence-policy-{list}" class="text-14 font-medium">{words[list]}</label>
							<textarea
								id="licence-policy-{list}"
								rows="5"
								spellcheck="false"
								autocapitalize="off"
								aria-describedby="licence-policy-hint"
								class="w-full rounded-sm border border-input bg-transparent px-2 py-1.5 font-mono text-14"
								disabled={save.isPending}
								value={form[list]}
								oninput={(event) => edit(shown, { [list]: event.currentTarget.value })}></textarea>
						</div>
					{/each}
					{#each ['unlisted', 'unknown'] as const as group (group)}
						<fieldset class="flex flex-col gap-2 text-14" disabled={save.isPending}>
							<legend class="mb-2 font-medium">{words[group]}</legend>
							{#each TREATMENTS as treatment (treatment)}
								<label class="flex items-start gap-2">
									<input
										type="radio"
										name="licence-policy-{group}"
										value={treatment}
										checked={form[group] === treatment}
										class="mt-1"
										onchange={() => edit(shown, { [group]: treatment })}
									/>
									<span>{words[treatment]}</span>
								</label>
							{/each}
						</fieldset>
					{/each}
					<button
						type="submit"
						class="w-fit rounded-sm border border-input px-3 py-1.5 text-14 font-medium"
						disabled={save.isPending}
					>
						{save.isPending ? words.saving : words.save}
					</button>
				</form>
				{#if save.error}<InlineError message={errorMessage(save.error)} />{/if}
				<p role="status" class="text-14 text-text-2">{applied ? words.saved : ''}</p>
			{:else}
				<LicencePolicyRules rules={shown} />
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
				<LicencePolicyHistory current={shown.version} />
			{/if}
		{/snippet}
	</Loaded>
</section>

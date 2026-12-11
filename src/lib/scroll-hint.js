/**
 * Svelte attachment for boxes that scroll without a visible scrollbar (see
 * `.scroll-hint` in app.css). Sets `data-fade` to `top`, `bottom`, `both` or
 * `none`, so the CSS can fade out the edge where more content is hidden. The
 * fade replaces the scrollbar as the cue that the box can be scrolled.
 *
 * @param {HTMLElement} node
 */
export const scrollHint = (node) => {
	const update = () => {
		const below = node.scrollHeight - node.clientHeight - node.scrollTop > 1;
		const above = node.scrollTop > 1;
		node.dataset.fade = below && above ? 'both' : below ? 'bottom' : above ? 'top' : 'none';
	};

	// The box resizes with the window; its content grows when a <details> opens
	// or the page changes.
	const resize = new ResizeObserver(update);
	const observeChildren = () => {
		resize.disconnect();
		resize.observe(node);
		for (const child of node.children) resize.observe(child);
		update();
	};
	const mutations = new MutationObserver(observeChildren);

	observeChildren();
	mutations.observe(node, {
		childList: true,
		subtree: true,
		attributes: true,
		attributeFilter: ['open']
	});
	node.addEventListener('scroll', update, { passive: true });

	return () => {
		resize.disconnect();
		mutations.disconnect();
		node.removeEventListener('scroll', update);
	};
};

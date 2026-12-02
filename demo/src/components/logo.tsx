/** The mark: a dancer in a backflip. The tail is the feet, the curve is the back, the dot is the head. Drawn, so it inherits the text color. */
export function Mark({ className = "size-5" }: { className?: string }) {
	return (
		<svg viewBox="0 0 48 48" fill="currentColor" aria-hidden="true" className={className}>
			<path d="M5.5 43C8.5 24 20.5 5 33.5 7C44.5 9 45.5 21 38.5 28.5C39.5 23 37 18.5 31.5 18C22.5 17 13.5 28 5.5 43Z" />
			<circle cx="34.8" cy="33.3" r="4.8" />
		</svg>
	);
}

export function Wordmark() {
	return (
		<span className="flex items-center gap-1.5 font-medium tracking-[-0.01em]">
			<Mark />
			Auth Dance
		</span>
	);
}

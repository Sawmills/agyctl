import React from "react";
import { TransitionSeries, linearTiming } from "@remotion/transitions";
import { fade } from "@remotion/transitions/fade";
import { SceneCentralAppAuth } from "./scenes/SceneCentralAppAuth";
import { SceneIntro } from "./scenes/SceneIntro";
import { SceneOutro } from "./scenes/SceneOutro";
import { SceneResetsShields } from "./scenes/SceneResetsShields";
import { SceneRoutingRelay } from "./scenes/SceneRoutingRelay";
import { SceneUsageStatus } from "./scenes/SceneUsageStatus";

export const TRANSITION_FRAMES = 12;
export const SCENE_DURATIONS = {
  intro: 115,
  usageStatus: 145,
  routingRelay: 155,
  resetsShields: 140,
  centralAppAuth: 145,
  outro: 110,
} as const;

export const TOTAL_DURATION_FRAMES =
  SCENE_DURATIONS.intro +
  SCENE_DURATIONS.usageStatus +
  SCENE_DURATIONS.routingRelay +
  SCENE_DURATIONS.resetsShields +
  SCENE_DURATIONS.centralAppAuth +
  SCENE_DURATIONS.outro -
  5 * TRANSITION_FRAMES;

export const AgyctlDemo: React.FC = () => {
  const timing = linearTiming({ durationInFrames: TRANSITION_FRAMES });

  return (
    <TransitionSeries>
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.intro}>
        <SceneIntro />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition presentation={fade()} timing={timing} />
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.usageStatus}>
        <SceneUsageStatus />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition presentation={fade()} timing={timing} />
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.routingRelay}>
        <SceneRoutingRelay />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition presentation={fade()} timing={timing} />
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.resetsShields}>
        <SceneResetsShields />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition presentation={fade()} timing={timing} />
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.centralAppAuth}>
        <SceneCentralAppAuth />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition presentation={fade()} timing={timing} />
      <TransitionSeries.Sequence durationInFrames={SCENE_DURATIONS.outro}>
        <SceneOutro />
      </TransitionSeries.Sequence>
    </TransitionSeries>
  );
};

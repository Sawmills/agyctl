import React from "react";
import { Composition, Still } from "remotion";
import { AgyctlDemo, TOTAL_DURATION_FRAMES } from "./AgyctlDemo";
import { SocialPreview } from "./SocialPreview";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="AgyctlDemo"
        component={AgyctlDemo}
        durationInFrames={TOTAL_DURATION_FRAMES}
        fps={30}
        width={1920}
        height={1080}
      />
      <Still
        id="SocialPreview"
        component={SocialPreview}
        width={1280}
        height={640}
      />
    </>
  );
};
